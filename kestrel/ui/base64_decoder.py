from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QFileDialog,
    QGroupBox, QHBoxLayout, QLabel, QMessageBox, QPlainTextEdit, QPushButton, QSplitter, QVBoxLayout)

from ..core.base64_codec import decode_base64
from ..core.pyc import hexdump

PREVIEW_BYTES = 64 << 10


class Base64Decoder(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle('Base64 decoder — Kestrel')
        self.resize(880, 620)
        self.data = None
        layout = QVBoxLayout(self)
        label = QLabel('Decode standard or URL-safe Base64, including Base64 data URIs. Whitespace is ignored.')
        label.setWordWrap(True)
        layout.addWidget(label)
        controls = QHBoxLayout()
        decode = QPushButton('Decode')
        decode.clicked.connect(self.decode)
        controls.addWidget(decode)
        self.allow_padding = QCheckBox('Allow missing padding')
        self.allow_padding.setChecked(True)
        controls.addWidget(self.allow_padding)
        controls.addStretch()
        self.presentation = QComboBox()
        self.presentation.addItems(['Text (UTF-8)', 'Hex bytes'])
        self.presentation.currentIndexChanged.connect(self.show_output)
        controls.addWidget(self.presentation)
        layout.addLayout(controls)
        splitter = QSplitter(Qt.Vertical)
        splitter.setChildrenCollapsible(False)
        font = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        for title, attribute, readonly in [('Base64 input', 'input', False), ('Decoded output', 'output', True)]:
            group = QGroupBox(title)
            group_layout = QVBoxLayout(group)
            editor = QPlainTextEdit()
            editor.setFont(font)
            editor.setReadOnly(readonly)
            editor.setAccessibleName(title)
            group_layout.addWidget(editor)
            setattr(self, attribute, editor)
            splitter.addWidget(group)
        self.input.setPlaceholderText('SGVsbG8sIEtlc3RyZWwh')
        self.input.textChanged.connect(self.invalidate)
        self.allow_padding.toggled.connect(self.invalidate)
        layout.addWidget(splitter, 1)
        self.status = QLabel('Paste a value and click Decode. Decoded content is displayed as data.')
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        footer = QHBoxLayout()
        self.copy_button = QPushButton('Copy preview')
        self.copy_button.clicked.connect(self.copy_preview)
        footer.addWidget(self.copy_button)
        footer.addStretch()
        self.save_button = QPushButton('Save decoded bytes…')
        self.save_button.clicked.connect(self.save_bytes)
        footer.addWidget(self.save_button)
        close = QPushButton('Close')
        close.clicked.connect(self.close)
        footer.addWidget(close)
        layout.addLayout(footer)
        self.invalidate()

    def copy_preview(self):
        QApplication.clipboard().setText(self.output.toPlainText())

    def invalidate(self):
        self.data = None
        self.output.clear()
        self.save_button.setEnabled(False)
        self.copy_button.setEnabled(False)
        self.status.setText('Paste a value and click Decode.')

    def decode(self):
        self.invalidate()
        try:
            self.data = decode_base64(self.input.toPlainText(), self.allow_padding.isChecked())
        except ValueError as exc:
            self.status.setText(str(exc))
            return
        try:
            self.data.decode('utf-8')
            binary = any(value < 32 and value not in (9, 10, 13) for value in self.data)
        except UnicodeDecodeError:
            binary = True
        self.presentation.setCurrentIndex(1 if binary else 0)
        self.save_button.setEnabled(True)
        self.copy_button.setEnabled(True)
        self.show_output()

    def show_output(self):
        if self.data is None:
            return
        preview = self.data[:PREVIEW_BYTES]
        if self.presentation.currentIndex() == 0:
            text = preview.decode('utf-8', errors='replace')
            note = 'UTF-8 preview; invalid or cut-off characters appear as replacement characters.'
        else:
            text = hexdump(preview)
            note = 'Hex preview.'
        self.output.setPlainText(text)
        suffix = f' Preview limited to {PREVIEW_BYTES:,} bytes; saving exports all bytes.' if len(self.data) > PREVIEW_BYTES else ''
        self.status.setText(f'Decoded {len(self.data):,} bytes. {note}{suffix}')

    def save_bytes(self):
        if self.data is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, 'Save decoded bytes', 'decoded.bin', 'All files (*)', options=QFileDialog.DontConfirmOverwrite)
        if not path:
            return
        try:
            with Path(path).open('xb') as stream:
                stream.write(self.data)
        except OSError as exc:
            QMessageBox.warning(self, 'Decoded bytes not saved', str(exc))
            return
        self.status.setText(f'Saved {len(self.data):,} decoded bytes to {path}.')
