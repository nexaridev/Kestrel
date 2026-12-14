import importlib.util
import json
import marshal
from pathlib import Path
import tempfile
import unittest
import zipfile
from types import SimpleNamespace

from kestrel.core.analysis import analyze,AnalysisResult
from kestrel.core.models import ModuleEntry,Kind
from kestrel.core.project_export import export_project
from kestrel.core.pyc import build_pyc


class ProjectExportTests(unittest.TestCase):
    def test_source_export_normalizes_non_utf8_coding_cookie(self):
        from kestrel.core.project_export import source_bytes
        text=source_bytes('# coding: cp1251\nmessage="Київ"\n')
        self.assertIn(b'coding: utf-8',text)
        compile(text,'exported.py','exec')

    def test_source_tree_preserves_package_assets_and_partial_bytecode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);archive=root/'project.zip'
            payload=marshal.dumps(compile('async def stream():\n yield 1\n','partial.py','exec'))
            with zipfile.ZipFile(archive,'w') as z:
                z.writestr('pkg/__init__.py','')
                z.writestr('pkg/main.py',"raise RuntimeError('never run')\n")
                z.writestr('partial.pyc',build_pyc(payload))
                z.writestr('assets/message.txt','Привіт')
            report=export_project(analyze(str(archive)),root/'out')
            self.assertEqual((root/'out/src/pkg/main.py').read_text(encoding='utf-8'),"raise RuntimeError('never run')\n")
            self.assertTrue((root/'out/src/pkg/__init__.py').exists())
            self.assertEqual((root/'out/assets/assets/message.txt').read_text(encoding='utf-8'),'Привіт')
            self.assertEqual((root/'out/bytecode/partial.pyc').read_bytes()[16:],payload)
            self.assertGreater(report['unresolved_entries'],0)
            self.assertFalse(report['executed'])
            self.assertTrue((root/'out/kestrel-export.json').is_file())

    def test_bytecode_package_paths_and_foreign_magic_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            entry=ModuleEntry('pkg',Kind.USER_MODULE,'pyz',typecode='1',payload=b'foreign',pyc_magic=bytes.fromhex('a70d0d0a'))
            result=AnalysisResult(path=str(root/'missing.exe'),entries=[entry])
            export_project(result,root/'out',mode='bytecode')
            self.assertEqual((root/'out/bytecode/pkg/__init__.pyc').read_bytes(),build_pyc(b'foreign',entry.pyc_magic))

    def test_traversal_and_case_collisions_do_not_escape_or_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            entries=[ModuleEntry(name,Kind.RESOURCE,'zip',payload=b'data') for name in ('../escape.txt','C:/escape.txt','/escape.txt','A.txt','a.txt')]
            result=AnalysisResult(entries=entries)
            report=export_project(result,root/'out')
            self.assertEqual(sum(e['status']=='failed' for e in report['entries']),3)
            self.assertTrue((root/'out/assets/A.txt').is_file())
            self.assertTrue((root/'out/assets/a__2.txt').is_file())
            self.assertFalse((root/'escape.txt').exists())
            with self.assertRaises(FileExistsError):export_project(result,root/'out')

    def test_dependencies_are_optional_and_editor_edits_unverified(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            entries=[ModuleEntry('main',Kind.ENTRYPOINT,'archive',payload=marshal.dumps(compile('x=1','main','exec')),pyc_magic=importlib.util.MAGIC_NUMBER),ModuleEntry('library',Kind.THIRD_PARTY,'zip',source='x=2')]
            result=AnalysisResult(entries=entries)
            report=export_project(result,root/'out',sources={('archive','main'):'x=3'})
            self.assertEqual((root/'out/src/main.py').read_text(),'x=3')
            self.assertEqual(report['entries'][0]['status'],'edited-unverified')
            self.assertFalse((root/'out/src/library.py').exists())
            export_project(result,root/'all',include_dependencies=True)
            self.assertTrue((root/'all/src/library.py').exists())

    def test_lua_source_and_complete_luac_chunk(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);chunk=b'\x1bLua'+b'original bytes'
            entries=[ModuleEntry('main.lua',Kind.ENTRYPOINT,'lua',source='return "hello"',content_type='lua-source'),
                     ModuleEntry('module',Kind.ENTRYPOINT,'lua',payload=b'prototype only',code=SimpleNamespace(main=True,chunk=chunk)),
                     ModuleEntry('module/child',Kind.USER_MODULE,'lua',code=SimpleNamespace(main=False,chunk=chunk))]
            result=AnalysisResult(entries=entries)
            report=export_project(result,root/'out',mode='bytecode')
            self.assertEqual((root/'out/src/main.lua').read_text(),'return "hello"')
            self.assertEqual((root/'out/bytecode/module.luac').read_bytes(),chunk)
            self.assertEqual(report['entries'][2]['status'],'included-in-parent-lua-chunk')

    def test_embedded_pyz_is_preserved_exactly(self):
        from tests.test_container import build_archive
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);path=root/'sample.exe';chunk=b'PYZ\0original encrypted or unsupported payload'
            path.write_bytes(build_archive([('PYZ.pyz','z',chunk,True)]))
            result=AnalysisResult(path=str(path))
            report=export_project(result,root/'out',mode='bytecode')
            self.assertEqual((root/'out/archives/PYZ.pyz').read_bytes(),chunk)
            self.assertEqual(report['entries'][0]['status'],'original-pyz')

    def test_cli_extract_source_and_bytecode(self):
        import contextlib,io
        from kestrel.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);path=root/'sample.pyc'
            path.write_bytes(build_pyc(marshal.dumps(compile('x=10','sample.py','exec'))))
            for command,directory in [('extract-project','source'),('extract-bytecode','raw')]:
                stream=io.StringIO()
                with contextlib.redirect_stdout(stream):status=main([command,str(path),'--directory',str(root/directory)])
                self.assertEqual(status,0,stream.getvalue())
                self.assertTrue(json.loads(stream.getvalue())['ok'])
