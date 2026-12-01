"""A standalone workspace for manually entered binary data."""
from pathlib import Path

from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QDialog, QFileDialog, QHBoxLayout, QLabel, QMessageBox, QPlainTextEdit,
    QPushButton, QVBoxLayout,
)

from ..core.pyc import hexdump

MAX_BYTES = 4096


def parse_bytes(text: str) -> bytes:
    try:
        data = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError("Enter two hex digits per byte, for example 48 69.") from exc
    if len(data) > MAX_BYTES:
        raise ValueError(f"The scratchpad holds up to {MAX_BYTES:,} bytes.")
    return data


def export_new_bin(path: Path, data: bytes) -> Path:
    if path.suffix.lower() != ".bin":
        path = path.with_suffix(".bin")
    with path.open("xb") as stream:
        stream.write(data)
    return path


class ByteScratchpad(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Byte Scratchpad")
        self.resize(760, 540)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Edit hex pairs to replace, insert, or delete bytes."))
        self.editor = QPlainTextEdit()
        self.editor.setAccessibleName("Editable hexadecimal bytes")
        self.editor.setPlaceholderText("48 69 21")
        fixed_font = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        self.editor.setFont(fixed_font)
        layout.addWidget(self.editor, 1)

        layout.addWidget(QLabel("Offset · Hex · ASCII"))
        self.preview = QPlainTextEdit()
        self.preview.setAccessibleName("Read-only byte preview")
        self.preview.setReadOnly(True)
        self.preview.setFont(fixed_font)
        layout.addWidget(self.preview, 2)

        footer = QHBoxLayout()
        self.status = QLabel()
        self.status.setWordWrap(True)
        footer.addWidget(self.status, 1)
        self.export_button = QPushButton("Save new .bin")
        self.export_button.clicked.connect(self._export)
        footer.addWidget(self.export_button)
        close = QPushButton("Close")
        close.clicked.connect(self.close)
        footer.addWidget(close)
        layout.addLayout(footer)

        self.editor.textChanged.connect(self._refresh)
        self._refresh()

    def _refresh(self) -> None:
        try:
            data = parse_bytes(self.editor.toPlainText())
        except ValueError as exc:
            self.preview.clear()
            self.status.setText(str(exc))
            self.export_button.setEnabled(False)
            return
        self.preview.setPlainText(hexdump(data))
        self.status.setText(f"{len(data):,} / {MAX_BYTES:,} bytes")
        self.export_button.setEnabled(bool(data))

    def _export(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Save new binary data", "scratch.bin", "Binary data (*.bin)",
            options=QFileDialog.DontConfirmOverwrite,
        )
        if not path:
            return
        try:
            target = export_new_bin(Path(path), parse_bytes(self.editor.toPlainText()))
        except FileExistsError:
            QMessageBox.warning(self, "File already exists", "Choose a new filename for your byte data.")
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Could not export bytes", str(exc))
        else:
            self.status.setText(f"Saved {target.name}")
