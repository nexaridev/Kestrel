import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from kestrel.core.native_workspace import NativeWorkspace


def report():
    return {'backend':'Ghidra', 'input':'fixture.exe', 'sha256':'abc', 'limits':'guessed', 'functions':[
        {'address':'1000','name':'calculate','source':'int calculate(int param_1)\n{\n  int v7;\n  v7 = param_1 * 10;\n  return v7;\n}\n',
         'line_map':[{'line':4,'addresses':['1002']}],
         'blocks':[{'address':'1000','instructions':['1000 MOV EAX, ECX'],'edges':[{'target':'1002','kind':'FALL_THROUGH'}]},
                   {'address':'1002','instructions':['1002 IMUL EAX, EAX, 10'],'edges':[]},
                   {'address':'1010','instructions':['1010 RET'],'edges':[]}],
         'calls':[], 'data_flow':[{'address':'1002','operation':'INT_MULT','output':{'id':2,'name':'v7'},
                                  'inputs':[{'id':1,'name':'param_1','constant':False},{'id':3,'name':'10','constant':True}]}]},
        {'address':'2000','name':'main','source':'int main() { return calculate(3); }','calls':[{'name':'calculate','address':'1000'},{'name':'puts','address':'EXTERNAL:0001'}]},
        {'address':'3000','name':'read_field','source':'int read_field(char *ctx) { return *(uint32_t *)(ctx + 0x18); }','calls':[]}]}


class NativeWorkspaceTests(unittest.TestCase):
    def test_rename_type_comments_and_undo_redo_preserve_report(self):
        original = report(); workspace = NativeWorkspace(original)
        workspace.edit('rename','1000',old='v7',new='total')
        workspace.edit('type','1000',symbol='total',type='uint32_t')
        text = workspace.render('1000')
        self.assertIn('uint32_t total;', text)
        self.assertIn('return total;', text)
        workspace.edit('comment','1000',line=4,text='Checks quantity. Привіт')
        workspace.undo(); self.assertFalse(workspace.state['comments'])
        workspace.redo(); self.assertIn('Привіт',workspace.state['comments']['1000']['4'])
        self.assertIn('int v7;',original['functions'][0]['source'])

    def test_global_rename_xrefs_static_trace_and_reachability(self):
        workspace = NativeWorkspace(report())
        workspace.edit('rename',old='calculate',new='estimate',scope='global')
        self.assertIn('estimate(3)',workspace.render('2000'))
        references = workspace.xrefs('estimate')
        self.assertEqual({r['function'] for r in references},{'1000','2000'})
        trace = workspace.trace('1000','v7')
        self.assertEqual(trace['operations'][0]['operation'],'INT_MULT')
        self.assertEqual(workspace.disconnected('1000'),{'1010'})
        graph = workspace.call_graph('2000',2).graph
        self.assertEqual(len(graph['blocks']),3)
        self.assertEqual(len(workspace.calls('1000')['callers']),1)

    def test_field_projection_is_explicit_and_reversible(self):
        workspace = NativeWorkspace(report())
        workspace.edit('field','3000',base='ctx',struct='Context',offset='0x18',field='flags',type='uint32_t')
        self.assertIn('ctx->flags',workspace.render('3000'))
        workspace.undo();self.assertIn('ctx + 0x18',workspace.render('3000'))
        with self.assertRaises(ValueError):workspace.edit('type','1000',symbol='v7',type='int; malicious()')

    def test_cli_batch_project_and_undo(self):
        from kestrel.cli import main
        from kestrel.core.project import fingerprint,load
        from contextlib import redirect_stdout
        import io
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);binary=root/'fixture.exe';binary.write_bytes(b'MZfixture')
            data=report();data.update(input=str(binary),sha256=fingerprint(binary))
            report_file=root/'report.json';report_file.write_text(json.dumps(data))
            project=root/'initial.kestrel.json';changed=root/'changed.kestrel.json';undone=root/'undo.kestrel.json'
            edits=root/'edits.json';edits.write_text(json.dumps([{'action':'rename','address':'1000','old':'v7','new':'total'}]))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(['native-session','create',str(binary),'--report',str(report_file),'--output',str(project)]),0)
                self.assertEqual(main(['native-session','batch',str(project),'--edits',str(edits),'--output',str(changed)]),0)
                self.assertEqual(main(['native-session','undo',str(changed),'--output',str(undone)]),0)
            self.assertEqual(load(changed)['state']['native_workspace']['aliases']['1000']['v7'],'total')
            self.assertFalse(load(undone)['state']['native_workspace']['aliases'])


class PseudocodeEditorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication
        cls.app=QApplication.instance() or QApplication([])

    def test_fold_highlight_search_and_original_text(self):
        from kestrel.ui.code_view import CodeView
        from PySide6.QtGui import QTextCursor
        view=CodeView();view.highlighter.set_language('c')
        text='int f(int count) {\n  count = count + 1;\n  return count;\n}\n'
        view.setPlainText(text)
        view.moveCursor(QTextCursor.Start);view.toggle_fold()
        self.assertFalse(view.document().findBlockByNumber(1).isVisible())
        self.assertEqual(view.toPlainText(),text)
        view.unfold_all();self.assertTrue(view.document().findBlockByNumber(1).isVisible())
        view.set_search_term('count');self.assertGreaterEqual(len(view.extraSelections()),3)
        view.close()

    def test_render_placeholder_never_becomes_native_draft_and_rename_updates_tabs(self):
        from kestrel.ui.main_window import MainWindow
        from kestrel.core.analysis import AnalysisResult
        from kestrel.core.project import fingerprint
        from PySide6.QtWidgets import QInputDialog
        class Pool:
            def start(self,task):self.task=task
        with tempfile.TemporaryDirectory() as temp:
            binary=Path(temp)/'fixture.exe';binary.write_bytes(b'MZfixture')
            data=report();data.update(input=str(binary),sha256=fingerprint(binary))
            window=MainWindow();window.pool=Pool()
            window.loaded_result=AnalysisResult(path=str(binary),entries=[])
            window._add_language_report(data)
            self.assertEqual(window.native_edits,{})
            window._rendered(window.current,'pseudocode',window.current.source,[])
            self.assertTrue(window.view.isReadOnly())
            with patch.object(QInputDialog,'getText',return_value=('quantity',True)):
                window.pseudo_tools.rename('param_1')
            self.assertIn('quantity',window.current.source)
            self.assertEqual(window.module_tabs.count(),1)
            window._rendered(window.current,'pseudocode',window.current.source,[])
            from PySide6.QtCore import Qt
            window.view.find('v7')
            window.pseudo_tools.trace()
            self.assertEqual(window.pseudo_tools.trace_text.count(),2)
            item=window.pseudo_tools.trace_text.item(1)
            self.assertEqual(item.data(Qt.UserRole),('1000',4))
            window.pseudo_tools._activate_item(item)
            self.assertEqual(window.view.textCursor().blockNumber(),3)
            window.pseudo_tools.edit_toggle.setChecked(True)
            window.view.setPlainText(window.view.toPlainText().replace('* 10','* 12'))
            self.assertIn('* 12',window.native_edits[window._entry_key(window.current)])
            with patch.object(QInputDialog,'getText',return_value=('estimate',True)):
                window.pseudo_tools.rename('calculate',global_scope=True)
            window._rendered(window.current,'pseudocode',window.current.source,[])
            self.assertIn('* 12',window.view.toPlainText())
            self.assertIn('estimate',window.current.name)
            self.assertIn(window._entry_key(window.current),window.native_edits)
            self.assertNotIn(('native-code','calculate @ 1000'),window.native_edits)
            window.close()
