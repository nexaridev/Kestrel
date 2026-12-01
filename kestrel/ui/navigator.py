"""Searchable navigation targets shared by functions and bookmarks."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QVBoxLayout, QLineEdit, QListWidget, QListWidgetItem, QLabel


class Navigator(QDialog):
    def __init__(self, title, targets, activate, parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(700, 460)
        layout = QVBoxLayout(self)
        search = QLineEdit()
        search.setPlaceholderText("Filter by module or function name…")
        layout.addWidget(search)
        self.items = QListWidget()
        for label, target in targets:
            item = QListWidgetItem(label)
            item.setData(Qt.UserRole, target)
            self.items.addItem(item)
        layout.addWidget(self.items)
        layout.addWidget(QLabel("Enter or double-click to navigate." if targets else "No navigation targets in the current workspace."))
        def filter_items(text):
            for index in range(self.items.count()):
                item = self.items.item(index)
                item.setHidden(text.casefold() not in item.text().casefold())
        search.textChanged.connect(filter_items)
        def choose(item=None):
            item = item or self.items.currentItem()
            if item and not item.isHidden():
                activate(item.data(Qt.UserRole))
                self.accept()
        self.items.itemActivated.connect(choose)
        search.returnPressed.connect(lambda: choose(next((self.items.item(i) for i in range(self.items.count()) if not self.items.item(i).isHidden()), None)))
        search.setFocus()
