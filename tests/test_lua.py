import base64
import contextlib
import io
import json
import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from kestrel.core.lua import OPCODES, parse, scopes, instructions, control_flow, inspect_lua, value_text
from kestrel.core.analysis import analyze, RenderTask
from kestrel.core.decompiler import RecoveryDecompiler

FIXTURES = json.loads((Path(__file__).parent / 'fixtures/lua_samples.json').read_text(encoding='utf-8'))


class LuaReaderTests(unittest.TestCase):
    def test_real_compiler_chunks_match_official_opcode_listings(self):
        self.assertEqual(len(FIXTURES), 40)
        for sample in FIXTURES:
            with self.subTest(version=sample['version'], sample=sample['sample'], stripped=sample['stripped']):
                chunk = base64.b64decode(sample['chunk'])
                root, properties = parse(chunk)
                self.assertEqual(root.version, sample['version'])
                self.assertEqual(properties['Trailing bytes'], '0')
                available = scopes(root)
                self.assertEqual(len(available), sample['functions'])
                self.assertEqual([i['opname'] for _,p in available for i in instructions(p)], sample['opcodes'])
                for _,p in available:
                    graph = control_flow(p)
                    ids = {b['id'] for b in graph['blocks']}
                    self.assertTrue(all(e['source'] in ids and e['target'] in ids and e['explanation'] for e in graph['edges']))
                    self.assertTrue(all(b['explanation'] for b in graph['blocks']))
                self.assertEqual(bool(root.lines), not sample['stripped'])

    def test_big_endian_lua_51(self):
        header = b'\x1bLua\x51\0\0\4\10\4\10\0'
        integer = lambda v: struct.pack('>I', v)
        word = OPCODES['5.1'].index('RETURN') | (1 << 23)
        chunk = header + b'\0'*8 + integer(0)*2 + bytes([0,0,2,2]) + integer(1) + integer(word) + integer(0)*5
        root, properties = parse(chunk)
        self.assertEqual(properties['Byte order'], 'Big-endian')
        self.assertEqual(instructions(root)[0]['opname'], 'RETURN')

    def test_truncated_and_corrupted_chunks_fail_without_allocating_claimed_vectors(self):
        data = base64.b64decode(FIXTURES[0]['chunk'])
        for length in (0,1,4,6,11,len(data)-1):
            with self.subTest(length=length), self.assertRaises(ValueError):
                parse(data[:length])
        for offset,value in ((5,1),(7,255),(9,8),(11,255)):
            bad = bytearray(data)
            bad[offset] = value
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                parse(bytes(bad))
        bad = data[:12] + (1 << 40).to_bytes(8,'little') + data[20:]
        with self.assertRaises(ValueError):
            parse(bad)

    def test_luajit_unknown_versions_and_source_are_distinguished(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'sample.lua'
            path.write_bytes(b'\x1bLJ\x02\0')
            result = analyze(str(path))
            self.assertEqual(result.format, 'LuaJIT bytecode')
            self.assertIsNone(result.entries[0].code)
            self.assertTrue(result.warnings)
            path.write_bytes(b'\x1bLua\x55\0')
            result = analyze(str(path))
            self.assertIn('5.5',result.format)
            self.assertIsNone(result.entries[0].code)
            path.write_text('print("text only")', encoding='utf-8')
            result = analyze(str(path))
            self.assertEqual(result.format,'Lua source')
            self.assertEqual(result.entries[0].source,'print("text only")')

    def test_content_detection_and_rendering_do_not_execute_lua(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'unknown.bin'
            path.write_bytes(base64.b64decode(FIXTURES[0]['chunk']))
            result = analyze(str(path))
            self.assertIsNone(result.error)
            self.assertEqual(result.format,'Lua 5.1 bytecode')
            rendered,warnings = RenderTask(result.entries[0],'lua-bytecode',RecoveryDecompiler())._render()
            self.assertIn('CONSTANTS',rendered)
            self.assertIn('LOADK',rendered)
            self.assertFalse(warnings)

    def test_cli_flow_and_original_source(self):
        from kestrel.cli import main
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'sample.luac'
            path.write_bytes(base64.b64decode(FIXTURES[2]['chunk']))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(['graph',str(path),'--module','<main>'])
            result = json.loads(output.getvalue())
            self.assertEqual(status,0,result)
            self.assertEqual(result['language'],'Lua')
            source = Path(directory)/'original.lua'
            source.write_text('local x=10\nprint(x)',encoding='utf-8')
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(['decompile',str(source)])
            self.assertEqual(status,0)
            self.assertTrue(json.loads(output.getvalue())['original_source'])

    def test_stripped_source_recovery_is_refused_even_if_backend_exists(self):
        from kestrel.core.lua_backend import decompile
        sample = next(f for f in FIXTURES if f['stripped'])
        with patch('kestrel.core.lua_backend.subprocess.run') as external:
            text,warnings = decompile(base64.b64decode(sample['chunk']))
        external.assert_not_called()
        self.assertIn('stripped',text)
        self.assertIn('unavailable',warnings[0])

    def test_missing_backend_preserves_instruction_inspection(self):
        from kestrel.core.lua_backend import decompile
        with patch('kestrel.core.lua_backend.backend', return_value=None):
            text,warnings = decompile(base64.b64decode(FIXTURES[0]['chunk']))
        self.assertIn('unavailable',text)
        self.assertIn('Missing: unluac.jar',warnings[0])


class LuaUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication
        cls.app = QApplication.instance() or QApplication([])

    def test_language_modes_marshal_guard_and_flow(self):
        from kestrel.ui.main_window import MainWindow,available_modes
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'sample.luac'
            sample = next(f for f in FIXTURES if f['version']=='5.4' and f['sample']=='functions' and not f['stripped'])
            path.write_bytes(base64.b64decode(sample['chunk']))
            result = analyze(str(path))
            root = result.entries[0]
            self.assertEqual(set(available_modes(root)),{'Lua source','Lua bytecode','Flow graph','Hex / Bytes','Strings / Imports','Blob evidence'})
            self.assertNotIn('Lua source',available_modes(result.entries[1]))
            window = MainWindow()
            window.entries = result.entries
            window.tree.set_entries(result.entries)
            with patch('kestrel.ui.main_window.pyc.load_code') as python_loader:
                window._prime_marshal()
            python_loader.assert_not_called()
            window.cache[(*window._entry_key(root),'lua')] = ('-- Lua preview\nlocal x = 10',[])
            window.show_module(root)
            self.assertEqual(window.mode.currentText(),'Lua source')
            self.assertEqual(window.view.highlighter.language,'lua')
            self.assertFalse(window.build_action.isEnabled())
            self.assertFalse(window.save_action.isEnabled())
            self.assertTrue(window.save_lua_action.isEnabled())
            self.assertTrue(window.engine_selector.isHidden())
            window.mode.setCurrentText('Flow graph')
            self.assertTrue(window.flow_view.scene.items())
            self.assertGreater(window.flow_view.selector.count(),1)
            window.close()
            # Dispose the native graphics/document tree while QApplication is
            # still alive; close() alone only hides widgets in offscreen tests.
            from PySide6.QtCore import QCoreApplication, QEvent
            window.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
