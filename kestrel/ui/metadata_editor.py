from pathlib import Path

from PySide6.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget,
    QTableWidgetItem, QPushButton, QFileDialog, QMessageBox)

from ..core.metadata import image_fields, pe_fields, edit_image, edit_pe


class MetadataEditor(QDialog):
    def __init__(self, source, payload=None, parent=None):
        super().__init__(parent)
        self.source = Path(source)
        self.payload = payload
        self.setWindowTitle('Edit metadata — Kestrel')
        self.resize(760, 560)
        self.format, fields = image_fields(payload) if payload is not None else ('PE', pe_fields(source))
        layout = QVBoxLayout(self)
        text = ('Edit PNG text or JPEG EXIF fields. Image pixels are preserved.' if payload is not None else
                'Edit EXE/DLL version information. All existing language tables are updated. Changes invalidate digital signatures.')
        note = QLabel(text + '\nDouble-click a value to edit it. Blank values remove fields. Save writes a new copy.')
        note.setWordWrap(True)
        layout.addWidget(note)
        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(['Field', 'Value'])
        self.table.setColumnWidth(0, 210)
        self.table.horizontalHeader().setStretchLastSection(True)
        for name, value in fields.items():
            self.add_field(name, value)
        layout.addWidget(self.table, 1)
        row = QHBoxLayout()
        add = QPushButton('Add field')
        add.clicked.connect(lambda: self.add_field())
        add.setEnabled(self.format != 'JPEG')
        row.addWidget(add)
        remove = QPushButton('Remove selected field')
        remove.clicked.connect(self.remove_field)
        row.addWidget(remove)
        row.addStretch()
        save = QPushButton('Save edited copy…')
        save.clicked.connect(self.save_copy)
        row.addWidget(save)
        close = QPushButton('Close')
        close.clicked.connect(self.reject)
        row.addWidget(close)
        layout.addLayout(row)
        self.saved_path = None

    def add_field(self, name='', value=''):
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(row, 0, QTableWidgetItem(name))
        self.table.setItem(row, 1, QTableWidgetItem(value))

    def remove_field(self):
        for row in sorted({index.row() for index in self.table.selectedIndexes()}, reverse=True):
            self.table.removeRow(row)

    def fields(self):
        fields = {}
        for row in range(self.table.rowCount()):
            name = self.table.item(row, 0).text().strip()
            value = self.table.item(row, 1).text()
            if not name:
                if value:
                    raise ValueError('Each value needs a field name.')
                continue
            if name in fields:
                raise ValueError(f'Duplicate field: {name}')
            fields[name] = value
        return fields

    def save_copy(self):
        try:
            fields = self.fields()
            extension = '.png' if self.format == 'PNG' else '.jpg' if self.format == 'JPEG' else self.source.suffix
            suggested = self.source.with_name(self.source.stem + '-edited' + extension)
            path, _ = QFileDialog.getSaveFileName(self, 'Save edited copy', str(suggested),
                f'{self.format} file (*{extension})', options=QFileDialog.DontConfirmOverwrite)
            if not path:
                return
            if self.payload is None:
                edit_pe(self.source, path, fields)
            else:
                edit_image(self.payload, path, fields)
        except (OSError, ValueError, UnicodeError) as exc:
            QMessageBox.warning(self, 'Metadata not saved', str(exc))
            return
        self.saved_path = path
        self.accept()
