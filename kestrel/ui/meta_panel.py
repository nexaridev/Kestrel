from __future__ import annotations

from PySide6.QtWidgets import (QTreeWidget, QTreeWidgetItem, QVBoxLayout,
                               QWidget, QLabel, QDialog, QPlainTextEdit)
from PySide6.QtCore import Qt


class MetaPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.title = QLabel("PROPERTIES")
        self.title.setObjectName("panelTitle")
        self.table = QTreeWidget()
        self.table.setColumnCount(2)
        self.table.setColumnWidth(0, 145)
        self.table.setHeaderLabels(["Property", "Value"])
        self.table.setRootIsDecorated(False)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(True)
        self.table.setUniformRowHeights(False)
        self.table.header().setStretchLastSection(True)
        self.table.itemDoubleClicked.connect(self._show_value)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(self.title)
        lay.addWidget(self.table, 1)

    def set_properties(self, title: str, properties: list[tuple[str, str]]) -> None:
        self.title.setText(title.upper())
        self.table.clear()
        for name, value in properties:
            value = str(value or '-')
            preview = value if len(value) <= 280 and value.count('\n') < 4 else value[:180].split('\n')[0] + '\n… Double-click for full details'
            item = QTreeWidgetItem([name, preview])
            item.setData(1, Qt.UserRole, value)
            item.setToolTip(0, name)
            item.setToolTip(1, value)
            self.table.addTopLevelItem(item)
        self.table.scrollToTop()

    def _show_value(self, item, column):
        dialog = QDialog(self)
        dialog.setWindowTitle(item.text(0))
        dialog.resize(760, 480)
        layout = QVBoxLayout(dialog)
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText(item.data(1, Qt.UserRole) or item.text(1))
        layout.addWidget(text)
        dialog.exec()
