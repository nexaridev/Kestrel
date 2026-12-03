import contextlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from kestrel.cli import main
from kestrel.core.flow import control_flow, scopes


class FlowTests(unittest.TestCase):
    def test_display_segments_preserve_all_instructions_and_real_branch_targets(self):
        code=compile('\n'.join(f'value_{n}={n}' for n in range(80))+'\nif flag:\n work()\n','demo','exec')
        raw=control_flow(code)
        shown=control_flow(code,max_block_instructions=24)
        self.assertGreater(len(shown['blocks']),len(raw['blocks']))
        self.assertEqual([i for b in raw['blocks'] for i in b['instructions']], [i for b in shown['blocks'] for i in b['instructions']])
        self.assertEqual([e['target'] for e in raw['edges'] if e['kind']=='branch'],[e['target'] for e in shown['edges'] if e['kind']=='branch'])
        for edge in shown['edges']:
            if edge['source'] not in {b['id'] for b in raw['blocks']}:
                self.assertIn(edge['kind'],('fallthrough','branch'))

    def test_branch_targets_are_blocks(self):
        code = compile("def f(x):\n    if x:\n        return 1\n    return 2\n", "demo", "exec")
        graph = control_flow(scopes(code)[1][1])
        ids = {b["id"] for b in graph["blocks"]}
        self.assertTrue(any(e["kind"] == "branch" for e in graph["edges"]))
        self.assertTrue(all(e["source"] in ids and e["target"] in ids for e in graph["edges"]))
        terminal = {b["id"] for b in graph["blocks"] if b["instructions"][-1]["opname"].startswith("RETURN")}
        self.assertFalse(any(e["source"] in terminal for e in graph["edges"]))

    def test_exception_edges(self):
        code = compile("try:\n    x = 1 / 0\nexcept Exception:\n    x = 2\n", "demo", "exec")
        self.assertTrue(any(e["kind"] == "exception" for e in control_flow(code)["edges"]))

    def test_loop_has_back_edge(self):
        code = compile("for x in range(3):\n    print(x)\n", "demo", "exec")
        self.assertTrue(any(e["target"] < e["source"] for e in control_flow(code)["edges"]))

    def test_cli_graph_does_not_execute_source(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "demo.pyz"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("__main__.py", "raise RuntimeError('must not run')")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["graph", str(path), "--module", "__main__.py"])
            self.assertEqual(status, 0)
            self.assertTrue(json.loads(output.getvalue())["blocks"])

    def test_cli_failure_is_json(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main(["inspect", "missing-file.pex"])
        self.assertEqual(status, 1)
        self.assertFalse(json.loads(output.getvalue())["ok"])

    def test_syntax_check_does_not_execute_source(self):
        from kestrel.core.build import validate_sources
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.py"
            path.write_text("raise RuntimeError('do not execute')", encoding="utf-8")
            validate_sources([path])
            path.write_text("def broken(:", encoding="utf-8")
            with self.assertRaises(SyntaxError):
                validate_sources([path])

    def test_flow_widget_switches_scopes(self):
        import os
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from kestrel.ui.flow_view import FlowView
        from kestrel.core.models import ModuleEntry, Kind
        app = QApplication.instance() or QApplication([])
        view = FlowView()
        code = compile("def demo(x):\n    if x:\n        return 1\n    return 2", "demo", "exec")
        entry = ModuleEntry("demo", Kind.USER_MODULE, "zip", code=code)
        view.set_entry(entry)
        self.assertEqual(view.selector.count(), 2)
        view.selector.setCurrentIndex(1)
        self.assertIn("blocks", view.note.text())
        self.assertTrue(view.scene.items())
        view.close()

    def test_graph_and_explanation_panels_resize_independently(self):
        import os
        os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
        from PySide6.QtWidgets import QApplication
        from kestrel.ui.flow_view import FlowView
        app = QApplication.instance() or QApplication([])
        view = FlowView()
        view.resize(1000, 800)
        view.show()
        app.processEvents()
        self.assertIs(view.details.parentWidget(), view.output_splitter)
        view.output_splitter.setSizes([300, 400])
        app.processEvents()
        self.assertGreater(view.details.height(), 160)
        before = view.details.height()
        view.resize(1000, 1000)
        app.processEvents()
        self.assertGreater(view.details.height(), before)
        view.output_splitter.setSizes([600, 150])
        app.processEvents()
        self.assertLess(view.details.height(), before)
        view.close()

    def test_layout_folds_long_chains_and_places_forks_side_by_side(self):
        from kestrel.core.flow_layout import layout_blocks
        graph = {"blocks": [{"id": i} for i in range(28)],
                 "edges": [{"source": i, "target": i+1} for i in range(27)]}
        positions = layout_blocks(graph)
        self.assertEqual(len(set(positions.values())), 28)
        self.assertGreater(len({x for x,y in positions.values()}), 1)
        self.assertLessEqual(len({y for x,y in positions.values()}), 4)
        fork = {"blocks": [{"id":i} for i in range(3)],
                "edges": [{"source":0,"target":1},{"source":0,"target":2}]}
        positions = layout_blocks(fork)
        self.assertEqual(positions[1][1], positions[2][1])
        self.assertNotEqual(positions[1][0], positions[2][0])

    def test_large_blocks_have_compact_cards_and_svg_export(self):
        import os
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from kestrel.ui.flow_view import FlowView
        from kestrel.core.models import ModuleEntry, Kind
        app = QApplication.instance() or QApplication([])
        view = FlowView()
        code = compile("\n".join(f"x{i} = {i}" for i in range(200)), "demo", "exec")
        view.set_entry(ModuleEntry("demo",Kind.USER_MODULE,"zip",code=code))
        self.assertTrue(all(item.boundingRect().height() < 200 for item in view._items.values()))
        item = next(iter(view._items.values()))
        item.setSelected(True)
        self.assertIn("STORE_NAME", view.details.toPlainText())
        self.assertGreater(view.canvas.transform().m11(), .5)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "flow.svg"
            view.save_svg(path)
            self.assertIn("<svg", path.read_text())
        view.close()

    def test_arrow_click_shows_explanation_and_highlights_endpoints(self):
        import os
        os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
        from PySide6.QtWidgets import QApplication
        from PySide6.QtCore import Qt
        from PySide6.QtTest import QTest
        from kestrel.ui.flow_view import FlowView, EdgeItem
        from kestrel.core.models import ModuleEntry,Kind
        app=QApplication.instance() or QApplication([])
        view=FlowView()
        view.resize(1000,800)
        code=compile('if flag:\n    value = 1\nelse:\n    value = 2', 'sample','exec')
        view.set_entry(ModuleEntry('sample',Kind.USER_MODULE,'zip',code=code))
        view.show()
        app.processEvents()
        view.fit()
        edge=next(item for item in view.scene.items() if isinstance(item,EdgeItem))
        point=view.canvas.mapFromScene(edge.path().pointAtPercent(.5))
        QTest.mouseClick(view.canvas.viewport(),Qt.LeftButton,pos=point)
        self.assertTrue(edge.isSelected())
        self.assertIn('Block ',view.details.toPlainText())
        self.assertIn('execution',view.details.toPlainText().lower())
        selected=view._edges[edge.data(0)]
        self.assertEqual(view._items[selected['source']].pen().widthF(),3)
        view.close()
