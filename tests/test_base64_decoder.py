import base64
import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from PySide6.QtWidgets import QApplication
from kestrel.core.base64_codec import decode_base64
from kestrel.ui.base64_decoder import Base64Decoder, PREVIEW_BYTES


class Base64Tests(unittest.TestCase):
    def test_text_unicode_wrapped_and_missing_padding(self):
        text = 'Hello, \u041f\u0440\u0438\u0432\u0456\u0442!'
        encoded = base64.b64encode(text.encode('utf-8')).decode('ascii')
        self.assertEqual(decode_base64(encoded), text.encode('utf-8'))
        self.assertEqual(decode_base64('SGVs\nbG8=\r\n'), b'Hello')
        self.assertEqual(decode_base64('SGVsbG8'), b'Hello')
        with self.assertRaises(ValueError):
            decode_base64('SGVsbG8', allow_missing_padding=False)

    def test_urlsafe_binary_and_data_uri(self):
        data = b'\xfb\xff\x00\x01'
        self.assertEqual(decode_base64(base64.urlsafe_b64encode(data).decode('ascii')), data)
        self.assertEqual(decode_base64('data:application/octet-stream;base64,' + base64.b64encode(data).decode('ascii')), data)

    def test_invalid_data_is_rejected(self):
        for text in ('', '!', 'A', 'SGVsbG8=garbage', '\u0410\u0411\u0412', 'data:text/plain,hello'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                decode_base64(text)


class DecoderUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_text_binary_and_invalid_input_refresh_buttons(self):
        dialog = Base64Decoder()
        dialog.input.setPlainText('SGVsbG8=')
        dialog.decode()
        self.assertEqual(dialog.output.toPlainText(), 'Hello')
        self.assertTrue(dialog.save_button.isEnabled())
        dialog.input.setPlainText('AP8=')
        self.assertIsNone(dialog.data)
        self.assertFalse(dialog.save_button.isEnabled())
        dialog.decode()
        self.assertEqual(dialog.presentation.currentText(), 'Hex bytes')
        self.assertIn('00 ff', dialog.output.toPlainText())
        dialog.input.setPlainText('!!!')
        dialog.decode()
        self.assertIsNone(dialog.data)
        self.assertFalse(dialog.save_button.isEnabled())
        self.assertIn('Invalid Base64', dialog.status.text())
        dialog.close()

    def test_save_exports_all_bytes_not_only_preview(self):
        dialog = Base64Decoder()
        data = b'hello' * (PREVIEW_BYTES // 5 + 100)
        dialog.input.setPlainText(base64.b64encode(data).decode('ascii'))
        dialog.decode()
        self.assertIn('Preview limited', dialog.status.text())
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'decoded.bin'
            with patch('kestrel.ui.base64_decoder.QFileDialog.getSaveFileName', return_value=(str(target), '')):
                dialog.save_bytes()
            self.assertEqual(target.read_bytes(), data)
            target.write_bytes(b'keep existing')
            with patch('kestrel.ui.base64_decoder.QFileDialog.getSaveFileName', return_value=(str(target), '')), patch('kestrel.ui.base64_decoder.QMessageBox.warning') as warning:
                dialog.save_bytes()
            warning.assert_called_once()
            self.assertEqual(target.read_bytes(), b'keep existing')
        dialog.close()
