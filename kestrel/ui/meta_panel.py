from __future__ import annotations

from PySide6.QtWidgets import (QTreeWidget, QTreeWidgetItem, QVBoxLayout,
                               QWidget, QLabel)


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

        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(self.title)
        lay.addWidget(self.table, 1)

    def set_properties(self, title: str, properties: list[tuple[str, str]]) -> None:
        self.title.setText(title.upper())
        self.table.clear()
        for name, value in properties:
            item = QTreeWidgetItem([name, value or "-"])
            item.setToolTip(0, name)
            item.setToolTip(1, value)
            self.table.addTopLevelItem(item)
