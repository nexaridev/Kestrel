import contextlib
import io
import json
import marshal
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
from PIL import Image
from kestrel.cli import main
from kestrel.core.pyc import build_pyc,LOCAL_MAGIC


class WorkbenchCLITests(unittest.TestCase):
    def command(self,*args,expected=0):
        out=io.StringIO()
        with contextlib.redirect_stdout(out):status=main(list(map(str,args)))
        value=json.loads(out.getvalue())
        self.assertEqual(status,expected,value)
        return value

    def test_base64_scratchpad_and_existing_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);target=root/'decoded.bin'
            self.command('base64','SGVsbG8=','--output',target)
            self.assertEqual(target.read_bytes(),b'Hello')
            self.command('base64','QQ==','--output',target,expected=1)
            self.assertEqual(target.read_bytes(),b'Hello')
            result=self.command('scratchpad','48 69','--output',root/'scratch.bin')
            self.assertEqual(result['length'],2)

    def test_values_and_source_edits_are_literal_and_preserve_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source.py';source.write_text("# comment\ncount=10\nname='Привіт'\n",encoding='utf-8')
            original=source.read_bytes();values=self.command('values',source)['values'];self.assertEqual(values[0]['name'],'count')
            changes=root/'changes.json';changes.write_text('[{"index":0,"value":"25"}]')
            self.command('edit-values',source,'--changes',changes,'--output',root/'edited.py')
            self.assertIn('count=25',(root/'edited.py').read_text())
            self.assertEqual(source.read_bytes(),original)

    def test_metadata_edit_read_and_clean(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'image.png';Image.new('RGB',(3,2),'red').save(source)
            original=source.read_bytes();fields=root/'fields.json';fields.write_text(json.dumps({'Title':'Привіт'},ensure_ascii=False),encoding='utf-8')
            self.command('metadata','edit',source,'--fields',fields,'--output',root/'changed.png')
            shown=self.command('metadata','show',root/'changed.png');self.assertIn('Привіт',json.dumps(shown,ensure_ascii=False))
            self.command('metadata','clean',root/'changed.png','--output',root/'clean.png')
            with Image.open(root/'clean.png') as im:self.assertNotIn('Title',im.text)
            self.assertEqual(source.read_bytes(),original)

    def test_views_reports_export_and_search(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'sample.zip'
            with zipfile.ZipFile(source,'w') as z:z.writestr('app.py','x=10\nprint(x)\n');z.writestr('notes.txt','hello asset')
            entries=self.command('views',source)['entries'];entry=next(e for e in entries if e['name']=='app.py')
            shown=self.command('view',source,'--module',entry['name'],'--mode','source');self.assertIn('x=10',shown['text'])
            self.command('export',source,'--module','notes.txt','--output',root/'note.txt')
            self.assertEqual((root/'note.txt').read_text(),'hello asset')
            self.command('export-all',source,'--directory',root/'all')
            self.assertTrue((root/'all/manifest.json').is_file())
            found=self.command('search',source,'print');self.assertTrue(found['matches'])

    def test_graph_scope_functions_and_svg(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'sample.pyc'
            source.write_bytes(build_pyc(marshal.dumps(compile('x=1\nif x:\n x=2\nelse:\n x=3\n','fixture','exec')),LOCAL_MAGIC))
            functions=self.command('functions',source,'--module','sample');self.assertIn('<module>',functions['scopes'])
            self.command('view',source,'--module','sample','--mode','graph','--output',root/'graph.svg')
            self.assertIn('<svg',(root/'graph.svg').read_text(encoding='utf-8'))
            disassembly=self.command('view',source,'--module','sample','--mode','bytecode');self.assertIn('LOAD_CONST',disassembly['text'])

    def test_project_state_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);binary=root/'sample.bin';binary.write_bytes(b'blob')
            self.command('project','create',root/'project.json','--input',binary)
            state=root/'state.json';state.write_text(json.dumps({'annotations':[{'container':'bin','name':'Raw binary','alias':'My blob','comment':'notes'}]}))
            self.command('project','update',root/'project.json','--state',state,'--output',root/'updated.json')
            project=self.command('project','read',root/'updated.json');self.assertEqual(project['state']['annotations'][0]['alias'],'My blob')
            binary.write_bytes(b'changed');self.command('project','read',root/'updated.json',expected=1)

    def test_cli_module_dispatch_and_capability_map(self):
        result=subprocess.run([sys.executable,'-m','kestrel','base64','SGk='],capture_output=True,text=True,timeout=20)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout)['utf8_preview'],'Hi')
        result=self.command('capabilities');self.assertIn('metadata',result['commands']);self.assertIn('gui_to_cli',result)

    def test_sandbox_configuration_without_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'inert.exe';source.write_bytes(b'inert fixture')
            result=self.command('sandbox','prepare',source,'--directory',root/'sessions')
            self.assertFalse(result['sample_executed']);self.assertIn('Disable',Path(result['configuration']).read_text())
