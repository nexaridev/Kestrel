import io
import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image
from PIL.PngImagePlugin import PngInfo
from kestrel.core.metadata import image_fields, edit_image, pe_fields, edit_pe


class ImageMetadataTests(unittest.TestCase):
    def test_png_unicode_edit_removal_and_exact_pixels(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'original.png'
            target = Path(directory) / 'edited.png'
            info = PngInfo()
            info.add_itxt('Author', 'Old author')
            info.add_itxt('Private field', 'Remove this')
            Image.new('RGB', (4, 3), 'red').save(source, pnginfo=info)
            original = source.read_bytes() + b'original trailing bytes'
            _, fields = image_fields(original)
            fields['Author'] = '\u0410\u0432\u0442\u043e\u0440'
            del fields['Private field']
            edit_image(original, target, fields)
            self.assertEqual(image_fields(target.read_bytes())[1]['Author'], fields['Author'])
            self.assertNotIn('Private field', image_fields(target.read_bytes())[1])
            with Image.open(io.BytesIO(original)) as first, Image.open(target) as second:
                self.assertEqual(first.tobytes(), second.tobytes())
            def idat(data):
                import struct
                chunks = []
                position = 8
                while position + 12 <= len(data):
                    length, = struct.unpack_from('!I', data, position)
                    if data[position + 4:position + 8] == b'IDAT':
                        chunks.append(data[position:position + length + 12])
                    position += length + 12
                return chunks
            self.assertEqual(idat(original), idat(target.read_bytes()))
            self.assertTrue(target.read_bytes().endswith(b'original trailing bytes'))
            with self.assertRaises(FileExistsError):
                edit_image(original, target, fields)

    def test_jpeg_unicode_exif_and_compressed_image_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'photo.jpg'
            target = Path(directory) / 'copy.jpg'
            exif = Image.Exif()
            exif[315] = 'Original author'
            exif[271] = 'Camera'
            Image.new('RGB', (8, 5), 'blue').save(source, exif=exif)
            original = source.read_bytes()
            _, fields = image_fields(original)
            fields['Author'] = '\u041f\u0440\u0438\u0432\u0456\u0442'
            fields['Description'] = 'Edited description'
            edit_image(original, target, fields)
            data = target.read_bytes()
            self.assertEqual(data[data.index(b'\xff\xda'):], original[original.index(b'\xff\xda'):])
            self.assertEqual(image_fields(data)[1]['Author'], fields['Author'])
            with Image.open(target) as image:
                self.assertEqual(image.getexif()[271], 'Camera')
            self.assertEqual(source.read_bytes(), original)

    def test_dialog_values_are_saved_to_a_real_copy(self):
        from PySide6.QtWidgets import QApplication
        from kestrel.ui.metadata_editor import MetadataEditor
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'photo.png'
            target = Path(directory) / 'edited.png'
            Image.new('RGB', (2, 2), 'green').save(source)
            dialog = MetadataEditor(source, source.read_bytes())
            for row in range(dialog.table.rowCount()):
                if dialog.table.item(row, 0).text() == 'Author':
                    dialog.table.item(row, 1).setText('New author')
            with patch('kestrel.ui.metadata_editor.QFileDialog.getSaveFileName', return_value=(str(target), '')):
                dialog.save_copy()
            self.assertEqual(dialog.saved_path, str(target))
            self.assertEqual(image_fields(target.read_bytes())[1]['Author'], 'New author')
            dialog.close()


@unittest.skipUnless(os.name == 'nt', 'Windows resource update API')
class PEMetadataTests(unittest.TestCase):
    def test_exe_version_unicode_and_overlay_survive(self):
        import pefile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'source.exe'
            target = Path(directory) / 'edited.exe'
            source.write_bytes(Path(sys.executable).read_bytes() + b'KESTREL_OVERLAY_PAYLOAD')
            original = source.read_bytes()
            fields = pe_fields(source)
            fields['CompanyName'] = '\u041a\u0435\u0441\u0442\u0440\u0435\u043b'
            fields['FileVersion'] = '2.3.4.5'
            fields['FileDescription'] = 'Test ' * 200
            edit_pe(source, target, fields)
            edited = pe_fields(target)
            self.assertEqual(edited['CompanyName'], fields['CompanyName'])
            self.assertEqual(edited['FileDescription'], fields['FileDescription'])
            self.assertEqual(source.read_bytes(), original)
            self.assertTrue(target.read_bytes().endswith(b'KESTREL_OVERLAY_PAYLOAD'))
            with pefile.PE(str(target)) as pe:
                self.assertEqual(pe.VS_FIXEDFILEINFO[0].FileVersionMS, 2 << 16 | 3)
                self.assertEqual(pe.VS_FIXEDFILEINFO[0].FileVersionLS, 4 << 16 | 5)
            with self.assertRaises(FileExistsError):
                edit_pe(source, target, fields)
            with self.assertRaises(ValueError):
                edit_pe(source, source, fields)

    def test_dll_version_can_be_edited_without_loading_it(self):
        dll = Path(sys.base_prefix) / f'python{sys.version_info.major}{sys.version_info.minor}.dll'
        if not dll.exists():
            self.skipTest('CPython DLL not available')
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'edited.dll'
            fields = pe_fields(dll)
            fields['Comments'] = 'Edited DLL metadata'
            edit_pe(dll, target, fields)
            self.assertEqual(pe_fields(target)['Comments'], fields['Comments'])

    def test_new_version_resource_and_invalid_version(self):
        import pefile
        from kestrel.core.metadata import _parse_version, _pack_version, _update_version, _node
        root = _node('VS_VERSION_INFO', b'\0' * 52, kind=0)
        _update_version(root, {'ProductName': 'New product', 'FileVersion': '1.0'})
        parsed = _parse_version(_pack_version(root))[0]
        self.assertEqual(parsed['children'][0]['children'][0]['children'][0]['key'], 'ProductName')
        with self.assertRaises(ValueError):
            _update_version(parsed, {'FileVersion': '99999.0'})
