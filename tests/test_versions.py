import unittest
from kestrel.core import pyc
from kestrel.core.analysis import concise_decompiler_warnings
from kestrel.core.models import ModuleEntry, Kind


class VersionTests(unittest.TestCase):
    def test_release_versions(self):
        for value, version in [(62211, "2.7"), (3413, "3.8"), (3439, "3.10"),
                               (3495, "3.11"), (3531, "3.12"), (3571, "3.13"), (3627, "3.14")]:
            self.assertEqual(pyc.version_from_magic(value.to_bytes(2, "little") + b"\r\n"), version)

    def test_unknown_is_not_guessed(self):
        self.assertEqual(pyc.version_from_magic(b"abcd"), "Unknown")
        self.assertEqual(pyc.version_from_magic(bytes(4)), "Unknown")
        self.assertEqual(pyc.version_from_cookie(0), "Unknown")

    def test_cookie_encoding(self):
        self.assertEqual(pyc.version_from_cookie(27), "2.7")
        self.assertEqual(pyc.version_from_cookie(39), "3.9")
        self.assertEqual(pyc.version_from_cookie(312), "3.12")
        self.assertEqual(pyc.version_from_cookie(314), "3.14")

    def test_warning_uses_detected_version(self):
        entry = ModuleEntry("demo", Kind.ENTRYPOINT, "pyc", python_version="3.10")
        warnings = concise_decompiler_warnings(entry, ["pycdc output is incomplete"])
        self.assertIn("3.10", warnings[0])
        self.assertNotIn("3.12", warnings[0])

    def test_foreign_cookie_blocks_local_unmarshal(self):
        import os
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from unittest.mock import patch
        from PySide6.QtWidgets import QApplication
        from kestrel.ui.main_window import MainWindow
        app = QApplication.instance() or QApplication([])
        window = MainWindow()
        entry = ModuleEntry("demo", Kind.USER_MODULE, "archive", payload=b"foreign", python_version="2.7")
        window.entries = [entry]
        with patch("kestrel.ui.main_window.pyc.load_code") as load:
            window._prime_marshal()
        load.assert_not_called()
        self.assertIn("2.7", entry.notes)
        window.close()

    def test_window_has_no_native_titlebar(self):
        import os
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QApplication
        from kestrel.ui.main_window import MainWindow
        app = QApplication.instance() or QApplication([])
        window = MainWindow()
        self.assertTrue(window.windowFlags() & Qt.FramelessWindowHint)
        self.assertIsNotNone(window.brand_strip)
        window.close()

    def test_historical_header_sizes_and_reconstruction(self):
        for value, size in [(62211, 8), (3131, 8), (48, 8), (3230, 12), (3379, 12), (3394, 16), (3531, 16)]:
            magic = value.to_bytes(2, "little") + b"\r\n"
            self.assertEqual(pyc.header_size(magic), size)
            blob = pyc.build_pyc(b"payload", magic)
            self.assertEqual(len(blob), size + len(b"payload"))
            self.assertEqual(pyc.strip_header(blob, magic), b"payload")
