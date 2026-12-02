import io
import contextlib
import json
import struct
import tempfile
import unittest
import wave
import zipfile
import zlib
from pathlib import Path

from kestrel.core.analysis import analyze, RenderTask
from kestrel.core.bebras import unpack
from kestrel.core.decompiler import ExternalDecompiler
from kestrel.ui.main_window import available_modes
from test_binary import build_pe


def archive(members):
    directory = struct.pack('<I', len(members))
    for name, payload in members:
        name = name.encode('utf-8')
        directory += struct.pack('<I', len(name)) + name + struct.pack('<I', len(payload))
    body = b''.join(p for _, p in members)
    raw = directory + struct.pack('<I', len(body)) + body
    return struct.pack('<I', len(raw)) + zlib.compress(raw)


class BebrasTests(unittest.TestCase):
    def test_original_source_unicode_json_and_svg(self):
        members = [('Bebras_main.lua', 'function setup() print("Привіт") end'.encode()),
                   ('ui.json', '{"name":"Бобер"}'.encode()),
                   ('picture.svg', b'<svg xmlns="http://www.w3.org/2000/svg" width="20" height="10"/>')]
        self.assertEqual(unpack(archive(members)), members)
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / 'data_base.bin'
            p.write_bytes(archive(members))
            result = analyze(str(p))
        self.assertIsNone(result.error)
        self.assertEqual(result.format, 'Length-prefixed zlib archive')
        source, text, svg = result.entries
        self.assertEqual(source.confidence,'verified')
        self.assertEqual(source.provenance['offset_basis'],'decompressed archive bytes')
        body=zlib.decompress(archive(members)[4:])
        offset=source.provenance['offset']
        self.assertEqual(body[offset:offset+source.size],source.payload)
        self.assertIn('Lua source', available_modes(source))
        self.assertNotIn('Approx. Python', available_modes(source))
        self.assertEqual(RenderTask(source, 'lua', ExternalDecompiler())._render()[0], members[0][1].decode())
        self.assertEqual(RenderTask(text, 'text', ExternalDecompiler())._render()[0], members[1][1].decode())
        self.assertIn('Image preview', available_modes(svg))

    def test_corruption_and_unsafe_names(self):
        valid = archive([('main.lua', b'print(1)')])
        for data in (valid[:-1], valid + b'extra', struct.pack('<I', 1 << 30) + valid[4:],
                     archive([('../escape.lua', b'x')]), archive([('C:/escape', b'x')]),
                     archive([('same', b'a'), ('same', b'b')])):
            with self.subTest(data=data[:20]), self.assertRaises(ValueError):
                unpack(data)
        body = bytearray(zlib.decompress(valid[4:]))
        struct.pack_into('<I', body, 4 + 4 + len('main.lua'), 999)
        with self.assertRaises(ValueError):
            unpack(struct.pack('<I', len(body)) + zlib.compress(body))

    def test_decompression_bomb_stops_at_declared_size(self):
        with self.assertRaises(ValueError):
            unpack(struct.pack('<I', 32) + zlib.compress(b'x' * (2 << 20)))

    def test_exe_companions_and_protected_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            exe = root / 'Bober.exe'
            exe.write_bytes(build_pe(False) + b'Bebras_main.lua\0try_chain_vfs_encrypted\0data_base.bin')
            original = archive([('Bebras_main.lua', b'function setup() end')])
            (root / 'data_base.bin').write_bytes(original)
            (root / 'data_jr.bin').write_bytes(b'encrypted example')
            result = analyze(str(exe))
            self.assertIsNone(result.error)
            self.assertEqual(result.format, 'Binary with Lua')
            self.assertTrue(any(e.name.endswith('/Bebras_main.lua') for e in result.entries))
            self.assertTrue(any(e.name=='data_jr.bin' and e.content_type=='blob' for e in result.entries))
            self.assertIn('data_jr.bin', '\n'.join(result.warnings))
            self.assertEqual((root / 'data_base.bin').read_bytes(), original)
            from kestrel.cli import main
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(['decompile', str(exe)])
            recovered = json.loads(output.getvalue())
            self.assertEqual(status, 0)
            self.assertEqual(recovered['source'], 'function setup() end')
            self.assertTrue(recovered['original_source'])
            self.assertFalse(recovered['executed'])

    def test_bin_embedded_audio_and_zip_source(self):
        wav = io.BytesIO()
        with wave.open(wav, 'wb') as output:
            output.setnchannels(1)
            output.setsampwidth(2)
            output.setframerate(8000)
            output.writeframes(b'\0\0' * 100)
        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, 'w') as output:
            output.writestr('script.lua', 'print("hello")')
            output.writestr('settings.json', '{"ok":true}')
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / 'assets.bin'
            p.write_bytes(b'prefix' + wav.getvalue() + zipped.getvalue())
            result = analyze(str(p))
        self.assertIsNone(result.error)
        audio = next(e for e in result.entries if e.content_type == 'audio')
        self.assertEqual(audio.payload, wav.getvalue())
        self.assertIn('Audio preview', available_modes(audio))
        self.assertTrue(any(e.content_type == 'lua-source' for e in result.entries))
        self.assertTrue(any(e.content_type == 'text' for e in result.entries))

    def test_unknown_bin_explains_instead_of_defaulting_to_random_strings(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / 'unknown.bin'
            p.write_bytes(b'\0\xff' * 100)
            result = analyze(str(p))
        self.assertEqual(result.entries[0].content_type, 'text')
        self.assertIn('No supported embedded files', result.entries[0].source)


class BebrasUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication
        cls.app = QApplication.instance() or QApplication([])

    def test_default_source_json_svg_and_blocked_external_resources(self):
        from PySide6.QtCore import QCoreApplication, QEvent
        from kestrel.ui.main_window import MainWindow
        from kestrel.ui.svg_preview import render_svg
        members = [('Bebras_main.lua', b'function setup() end'), ('ui.json', b'{"ok":true}'),
                   ('image.svg', b'<svg xmlns="http://www.w3.org/2000/svg" width="20" height="10"><rect width="20" height="10" fill="red"/></svg>')]
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / 'data_base.bin'
            p.write_bytes(archive(members))
            result = analyze(str(p))
            window = MainWindow()
            try:
                for entry in result.entries:
                    if entry.content_type in ('lua-source', 'text'):
                        mode = 'lua' if entry.container == 'lua' else 'text'
                        window.cache[(*window._entry_key(entry), mode)] = (entry.source, [])
                window._loaded(result)
                self.assertEqual(window.mode.currentText(), 'Lua source')
                self.assertEqual(window.view.toPlainText(), 'function setup() end')
                self.assertFalse(window.build_action.isEnabled())
                window.show_module(result.entries[1])
                self.assertEqual(window.mode.currentText(), 'Text / Code')
                self.assertEqual(window.view.toPlainText(), '{"ok":true}')
                window.show_module(result.entries[2])
                self.assertEqual(window.mode.currentText(), 'Image preview')
                self.assertFalse(window.image_label.pixmap().isNull())
                external = members[2][1].replace(b'<rect', b'<image href="file:///private.png"/><rect')
                self.assertTrue(render_svg(external).isNull())
            finally:
                window.close()
                window.deleteLater()
                QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
