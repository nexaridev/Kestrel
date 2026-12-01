from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtGui import QFont, QFontDatabase, QIcon
from PySide6.QtWidgets import QApplication

from .ui.main_window import MainWindow

APP_STYLESHEET = """
QWidget {
    background: #10151b;
    color: #d7dee7;
    font-size: 10pt;
}
QMainWindow { background: #0b1015; }
QToolBar {
    background: #111820;
    border: 0;
    border-bottom: 1px solid #27313b;
    spacing: 6px;
    padding: 5px 8px;
}
QToolButton, QPushButton {
    background: #1a242e;
    border: 1px solid #2e3b48;
    border-radius: 4px;
    padding: 6px 10px;
}
QToolButton:hover, QPushButton:hover { background: #23313d; }
QToolButton:pressed, QPushButton:pressed { background: #182129; }
QToolButton:disabled, QPushButton:disabled { color: #64717e; }
QToolButton, QPushButton { min-height: 20px; }
QLineEdit, QComboBox, QTreeWidget, QPlainTextEdit {
    background: #0d1319;
    border: 1px solid #27313b;
    border-radius: 4px;
    selection-background-color: #176b68;
    padding: 5px;
}
QTreeWidget { alternate-background-color: #111820; }
QTreeWidget::item { padding: 4px 2px; }
QTreeWidget::item:selected {
    background: #173a3a;
    color: #e6fffb;
}
QHeaderView::section {
    background: #151e26;
    color: #92a1af;
    border: 0;
    border-bottom: 1px solid #27313b;
    padding: 5px;
}
QSplitter::handle { background: #27313b; width: 3px; }
QSplitter::handle:hover { background: #397f79; }
QMenuBar, QMenu { background: #111820; }
QMenu::item:selected { background: #173a3a; }
QLabel#brand { color: #6fd0c4; font-size: 16pt; font-weight: 700; }
QLabel#brandTag { color: #8392a1; font-size: 9pt; }
QLabel#panelTitle { color: #91a2b1; font-size: 9pt; font-weight: 700; }
QLabel#editorTitle { color: #eef3f8; font-size: 11pt; font-weight: 600; }
QLabel#modeNote {
    background: #282314;
    color: #e2c87e;
    border: 1px solid #4a4126;
    border-radius: 4px;
    padding: 6px 9px;
}
QLabel#warning {
    background: #282314;
    color: #d8c184;
    border: 1px solid #4a4126;
    border-radius: 4px;
    padding: 7px 10px;
}
QLabel#status, QLabel#subtle { color: #8c9aa8; padding: 4px 8px; }
"""


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Kestrel desktop workbench")
    parser.add_argument("file", nargs="?", help="File to inspect at startup")
    options = parser.parse_args(sys.argv[1:] if argv is None else argv)
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Nexaridev.Kestrel")
    app = QApplication([sys.argv[0]])
    configure_application(app)
    win = MainWindow()
    win.show()
    if options.file:
        QTimer.singleShot(0, lambda: win.open_file(options.file))
    return app.exec()


def configure_application(app: QApplication) -> None:
    app.setApplicationName("Kestrel")
    app.setApplicationDisplayName("Kestrel - Recovery Workbench")
    font_path = Path(r"C:\Windows\Fonts\segoeui.ttf")
    if sys.platform == "win32" and font_path.is_file():
        QFontDatabase.addApplicationFont(str(font_path))
    app.setFont(QFont("Segoe UI", 10))
    icon = Path(__file__).parent / "ui" / "assets" / "kestrel.ico"
    if not icon.is_file():
        icon = icon.with_suffix(".svg")
    if icon.is_file():
        app.setWindowIcon(QIcon(str(icon)))
    app.setStyle("Fusion")
    app.setStyleSheet((APP_STYLESHEET + MODERN_STYLESHEET + COMPACT_STYLESHEET).replace("__CLOSE_ICON__", (Path(__file__).parent / "ui/assets/close.svg").as_posix()))


MODERN_STYLESHEET = """
QWidget { background: #0d1017; color: #dfe5ef; font-size: 10pt; }
QMainWindow, QMenuBar, QMenu, QToolBar { background: #090c12; }
QToolBar { padding: 10px 18px; border-bottom: 1px solid #202633; spacing: 10px; }
QPushButton, QToolButton { background: #191f2b; border: 1px solid #2b3445;
    border-radius: 9px; padding: 8px 16px; }
QPushButton:hover, QToolButton:hover { background: #25334a; border-color: #6488ac; }
QPushButton#primary { background: #9cded9; color: #0a252b; font-weight: 600; border: 0; }
QPushButton#primary:hover { background: #bceeea; }
QLineEdit, QComboBox, QTreeWidget, QPlainTextEdit { background: #10151e;
    border: 1px solid #252d3b; border-radius: 9px; padding: 8px; selection-background-color: #284d62; }
QLineEdit:focus, QComboBox:focus { border-color: #72b6ca; }
QTreeWidget::item { padding: 7px 4px; }
QTreeWidget::item:selected { background: #20384a; color: #c2eeec; border-radius: 5px; }
QHeaderView::section { background: #171e2a; border-color: #252d3b; padding: 8px; }
QLabel#brand { color: #b4e8e3; font-size: 18pt; letter-spacing: 3px; }
QLabel#brandTag, QLabel#panelTitle { color: #8395ae; }
QLabel#warning { background: #141c29; color: #a2b4cd; border: 1px solid #27364b;
    border-radius: 8px; padding: 10px 16px; }
QLabel#modeNote { background: #252116; border-radius: 8px; }
QSplitter::handle { background: #1e2736; width: 2px; }
QLabel#welcomeMark { background: transparent; color: #b3ede5; font-size: 48pt; font-weight: 700; }
QLabel#welcomeTitle { background: transparent; color: #f1f5fb; font-size: 30pt; font-weight: 600; }
QLabel#welcomeSubtitle { background: transparent; color: #8999af; font-size: 11pt; }
QWidget#welcomeCard { background: #121923; border: 1px solid #293444; border-radius: 14px; }
QWidget#welcomeCard QLabel { background: transparent; }
QWidget#brandStrip { background: #111a27; border-bottom: 1px solid #2a3a4d; padding: 8px; }
QWidget#brandStrip QLabel { background: transparent; }
QLabel#packageSummary { color: #a2d9d6; padding: 8px 16px; font-size: 10pt; }
QLabel#editorTitle { color: #c9eee9; font-size: 13pt; padding: 6px 0; }
QLabel#panelTitle { padding: 7px 0; letter-spacing: 1px; }
QScrollBar:horizontal { background: #10151e; height: 10px; margin: 0; }
QScrollBar::handle:horizontal { background: #354259; border-radius: 5px; min-width: 24px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QScrollBar:vertical { background: #10151e; width: 10px; margin: 0; }
QScrollBar::handle:vertical { background: #354259; border-radius: 5px; min-height: 24px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
"""

COMPACT_STYLESHEET = """
QWidget#topbar { background: #1c1d21; border-bottom: 1px solid #303139; }
QWidget#topbar QMenuBar { background: transparent; font-size: 9pt; color: #a6abb7; }
QWidget#topbar QMenuBar::item { padding: 8px 12px; background: transparent; }
QWidget#topbar QMenuBar::item:selected { color: #e1e9f6; background: #2a2d35; }
QLabel#windowCaption { color: #78828f; background: transparent; font-size: 9pt; }
QPushButton#windowControl, QPushButton#closeWindow { background: transparent; border: 0;
    border-radius: 0; padding: 0; color: #b6bdca; font-size: 14pt; min-height: 0; }
QPushButton#windowControl:hover { background: #343840; color: white; }
QPushButton#closeWindow:hover { background: #b83f55; color: white; }
QToolButton { padding: 5px 12px; font-size: 9pt; }
QTabBar#moduleTabs { background: #0b1018; border-bottom: 1px solid #253648; }
QTabBar#moduleTabs::tab { background: #121a26; color: #8195ac; padding: 10px 22px;
    border: 1px solid #253244; border-bottom: 0; border-top-left-radius: 8px; border-top-right-radius: 8px;
    margin-right: 4px; min-width: 90px; max-width: 220px; }
QTabBar#moduleTabs::tab:selected { background: #203445; color: #d1f4ef; border-top: 2px solid #81d4cb; }
QTabBar#moduleTabs::tab:hover { color: #d1f4ef; background: #1a2a3b; }
QTabBar#moduleTabs::close-button { image: url("__CLOSE_ICON__"); width: 12px; height: 12px;
    padding: 3px; border-radius: 4px; background: transparent; }
QTabBar#moduleTabs::close-button:hover { background: #3a5063; }
QWidget#brandStrip { padding: 4px; background: #0e1520; }
QLabel#brand { font-size: 14pt; letter-spacing: 2px; }
QLabel#brandTag { font-size: 8pt; }
QLabel#warning { border: 0; padding: 6px 16px; font-size: 9pt; }
"""
