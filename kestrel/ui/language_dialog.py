"""Explicit background native/JVM analysis; no target entry point is executed."""
from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import QDialog, QVBoxLayout, QLabel, QPushButton, QSpinBox, QHBoxLayout, QLineEdit


class LanguageWorker(QThread):
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, path, count, parent=None, processor=None, base_address=None):
        super().__init__(parent)
        self.path, self.count = path, count
        self.processor, self.base_address = processor, base_address

    def run(self):
        try:
            from ..core.language_backends import analyze_jvm, analyze_native, format_kind
            report = analyze_jvm(self.path) if not self.processor and (format_kind(self.path) or '').startswith('JVM') else analyze_native(self.path, max_functions=self.count, processor=self.processor, base_address=self.base_address)
            self.completed.emit(report)
        except Exception as exc:
            self.failed.emit(str(exc))


class LanguageDialog(QDialog):
    def __init__(self, path, parent=None):
        super().__init__(parent)
        self.setWindowTitle('Recover native / JVM code')
        self.resize(600, 230)
        self.report = None
        self.path = path
        self.worker = None
        layout = QVBoxLayout(self)
        self.note = QLabel('Ghidra: native C-like pseudocode, functions, calls and control flow.\nCFR: Java-like source from JVM class / JAR files.\n\nStatic analysis can infer names and types incorrectly.')
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        row = QHBoxLayout()
        row.addWidget(QLabel('Maximum native functions'))
        self.count = QSpinBox(); self.count.setRange(1, 1000); self.count.setValue(200)
        row.addWidget(self.count)
        layout.addLayout(row)
        layout.addWidget(QLabel('Raw processor (optional; empty uses format detection)'))
        self.processor = QLineEdit(); self.processor.setPlaceholderText('x86:LE:64:default')
        layout.addWidget(self.processor)
        layout.addWidget(QLabel('Raw base / entry address (hexadecimal)'))
        self.base_address = QLineEdit(); self.base_address.setPlaceholderText('0x0')
        layout.addWidget(self.base_address)
        self.start = QPushButton('Analyze code')
        self.start.clicked.connect(self.analyze)
        layout.addWidget(self.start)

    def analyze(self):
        self.start.setEnabled(False)
        self.note.setText('Analyzing statically… This may take up to three minutes.\nThe input program is not being run.')
        self.worker = LanguageWorker(self.path, self.count, self, self.processor.text().strip() or None, self.base_address.text().strip() or None)
        self.worker.completed.connect(self.done_report)
        self.worker.failed.connect(self.failed)
        self.worker.start()

    def done_report(self, report):
        self.worker.wait()
        self.report = report
        self.accept()

    def failed(self, message):
        self.worker.wait()
        self.note.setText(message + '\n\nCLI setup: kestrel-cli backends install --backend ghidra (or cfr). Java is required separately.')
        self.start.setEnabled(True)

    def reject(self):
        if self.worker and self.worker.isRunning():
            return
        super().reject()
