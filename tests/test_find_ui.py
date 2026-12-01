from __future__ import annotations

import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from kestrel.app import configure_application
from kestrel.ui.main_window import MainWindow


class MainWindowFindTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])
        configure_application(cls.app)

    def setUp(self) -> None:
        self.window = MainWindow()
        self.window.view.setPlainText("first hit then hit")
        self.window.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        self.window.close()

    def test_ctrl_f_searches_and_wraps(self) -> None:
        QTest.keyClick(self.window.view, Qt.Key_F, Qt.ControlModifier)
        self.assertTrue(self.window.find_bar.isVisible())
        self.assertFalse(self.window.windowIcon().isNull())
        self.assertEqual(self.app.font().family(), "Segoe UI")

        self.window.find_input.setText("hit")
        QTest.keyClick(self.window.find_input, Qt.Key_Return)
        self.assertEqual(self.window.view.textCursor().selectionStart(), 6)

        self.window._find_text()
        self.assertEqual(self.window.view.textCursor().selectionStart(), 15)
        self.window._find_text()
        self.assertEqual(self.window.view.textCursor().selectionStart(), 6)

    def test_reports_when_search_has_no_match(self) -> None:
        self.window.find_input.setText("missing")
        self.window._find_text()
        self.assertEqual(self.window.find_result.text(), "No match")


if __name__ == "__main__":
    unittest.main()
