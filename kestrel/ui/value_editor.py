from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog, QVBoxLayout, QLabel, QTableWidget, QTableWidgetItem,
                              QDialogButtonBox, QMessageBox)
from ..core.source_edits import editable_values, change_values


class ValueEditor(QDialog):
    def __init__(self, source, parent=None):
        super().__init__(parent)
        self.source = source
        self.result_source = None
        self.values = editable_values(source)
        self.setWindowTitle('Change values — Kestrel')
        self.resize(850, 520)
        layout = QVBoxLayout(self)
        label = QLabel('Double-click a value to change it. Use Python literals, such as "New title", 10 or True.\nApply updates the source editor. Build edited EXE saves a separate executable.')
        label.setWordWrap(True)
        layout.addWidget(label)
        self.table = QTableWidget(len(self.values), 3)
        self.table.setHorizontalHeaderLabels(['Variable', 'Scope', 'Value'])
        self.table.setColumnWidth(0, 190)
        self.table.setColumnWidth(1, 220)
        self.table.horizontalHeader().setStretchLastSection(True)
        for row, value in enumerate(self.values):
            for column, text in enumerate((value.name, value.scope, value.text)):
                item = QTableWidgetItem(text)
                if column < 2:
                    item.setFlags(item.flags() & ~Qt.ItemIsEditable)
                self.table.setItem(row, column, item)
        layout.addWidget(self.table)
        if not self.values:
            layout.addWidget(QLabel('No literal assignments found. You can still edit code directly in Approx. Python.'))
        buttons = QDialogButtonBox(QDialogButtonBox.Apply | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Apply).clicked.connect(self.apply)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def apply(self):
        changes = {(value.start, value.end): self.table.item(row, 2).text() for row, value in enumerate(self.values)
                   if self.table.item(row, 2).text() != value.text}
        try:
            self.result_source = change_values(self.source, changes)
        except (ValueError, SyntaxError) as exc:
            QMessageBox.warning(self, 'Value not changed', str(exc))
            return
        self.accept()
