import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
import marshal
import unittest

from PySide6.QtWidgets import QApplication
from kestrel.core.models import Kind, ModuleEntry, Status
from kestrel.ui.main_window import MainWindow


class PendingPool:
    def __init__(self):
        self.tasks = []

    def start(self, task):
        self.tasks.append(task)


class EngineSelectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_switching_isolates_results_edits_and_late_callbacks(self):
        window = MainWindow()
        window.pool = PendingPool()
        code = compile('x = 1', 'sample', 'exec')
        entry = ModuleEntry('sample', Kind.ENTRYPOINT, 'archive', payload=marshal.dumps(code), code=code)
        window.entries = [entry]
        window.tree.set_entries([entry])
        window.show_module(entry)
        self.assertEqual(window.engine_selector.currentText(), 'Kestrel')
        self.assertFalse(window.engine_selector.isHidden())
        native = window.pool.tasks[-1]
        self.assertEqual(native.decompiler.engine, 'native')
        self.assertIsNot(native.entry, entry)
        native.entry.diagnostics = 'Native diagnostic'
        native.signals.ok.emit(native.entry, 'approx', 'x = 1', [])
        window.view.setPlainText('x = 42')
        key = window._entry_key(entry)
        self.assertIn(key, window.unsaved_sources)
        window.engine_selector.setCurrentText('pycdc')
        external = window.pool.tasks[-1]
        self.assertEqual(external.decompiler.engine, 'pycdc')
        self.assertNotIn(key, window.source_buffers)
        native.signals.ok.emit(native.entry, 'approx', 'OLD NATIVE RESULT', [])
        self.assertNotEqual(window.view.toPlainText(), 'OLD NATIVE RESULT')
        external.entry.diagnostics = 'pycdc diagnostic'
        external.signals.ok.emit(external.entry, 'approx', 'x = 2', [])
        self.assertEqual(window.view.toPlainText(), 'x = 2')
        self.assertEqual(entry.diagnostics, 'pycdc diagnostic')
        window.view.setPlainText('x = 99')
        window.engine_selector.setCurrentText('Kestrel')
        self.assertEqual(window.view.toPlainText(), 'x = 42')
        self.assertEqual(entry.diagnostics, 'Native diagnostic')
        self.assertIn(key, window.unsaved_sources)
        external.signals.err.emit(external.entry, 'approx', 'late error')
        self.assertNotEqual(entry.status, Status.FAILED)
        self.assertEqual(window.view.toPlainText(), 'x = 42')
        window.engine_selector.setCurrentText('pycdc')
        self.assertEqual(window.view.toPlainText(), 'x = 99')
        self.assertIn(key, window.unsaved_sources)
        window.close()

    def test_selector_is_hidden_for_non_recovery_views(self):
        window = MainWindow()
        window.pool = PendingPool()
        code = compile('x = 1', 'sample', 'exec')
        entry = ModuleEntry('sample', Kind.ENTRYPOINT, 'archive', code=code)
        window.show_module(entry)
        self.assertFalse(window.engine_selector.isHidden())
        window.mode.setCurrentText('Flow graph')
        self.assertTrue(window.engine_selector.isHidden())
        image = ModuleEntry('sample.png', Kind.RESOURCE, 'image', content_type='image')
        window.show_module(image)
        self.assertTrue(window.engine_selector.isHidden())
        window.close()

    def test_cached_incomplete_recovery_keeps_partial_status(self):
        window=MainWindow();window.pool=PendingPool()
        code=compile('x=1','fixture','exec')
        entry=ModuleEntry('fixture',Kind.USER_MODULE,'pyc',code=code,status=Status.DECOMPILED)
        window.cache[(*window._entry_key(entry),'approx')]=('# incomplete source',['Kestrel native recovery incomplete: scope mismatch'])
        window.show_module(entry)
        self.assertEqual(entry.status,Status.PARTIAL)
        self.assertEqual(entry.confidence,'unresolved')
        self.assertFalse(window.build_action.isEnabled())
        window.close()
