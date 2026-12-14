from PySide6.QtWidgets import QDialog,QVBoxLayout,QLabel,QCheckBox,QPlainTextEdit,QPushButton,QHBoxLayout,QFileDialog,QMessageBox


class StripDialog(QDialog):
    def __init__(self,source,editable,parent=None):
        super().__init__(parent)
        self.source=source;self.result_source=None
        self.setWindowTitle('Strip unused functions');self.resize(850,650)
        layout=QVBoxLayout(self)
        note=QLabel('Static preview. Keeps methods, decorators, callbacks and public functions. Dynamic lookup can prevent removal. This does not patch the EXE.')
        note.setWordWrap(True);layout.addWidget(note)
        self.closed=QCheckBox('Treat as a closed script: also remove unreferenced public functions')
        layout.addWidget(self.closed)
        self.summary=QLabel();self.summary.setWordWrap(True);layout.addWidget(self.summary)
        self.preview=QPlainTextEdit();self.preview.setReadOnly(True);layout.addWidget(self.preview,1)
        row=QHBoxLayout();layout.addLayout(row)
        save=QPushButton('Save stripped copy…');save.clicked.connect(self.save_copy);row.addWidget(save)
        self.apply=QPushButton('Apply to editor');self.apply.setEnabled(editable)
        self.apply.clicked.connect(self.apply_source);row.addWidget(self.apply)
        close=QPushButton('Close');close.clicked.connect(self.reject);row.addWidget(close)
        self.closed.toggled.connect(self.refresh)
        self.refresh()

    def refresh(self):
        from ..core.strip_code import strip_unused
        try:
            self.report=strip_unused(self.source,closed_world=self.closed.isChecked())
            self.preview.setPlainText(self.report['source'])
            self.summary.setText('Remove: '+(', '.join(item['name'] for item in self.report['removed']) or 'none')+'\n'+'\n'.join(self.report['warnings']))
        except (SyntaxError,ValueError) as exc:
            self.report=None;self.summary.setText(str(exc));self.preview.clear()

    def apply_source(self):
        if self.report:
            self.result_source=self.report['source'];self.accept()

    def save_copy(self):
        if not self.report:return
        path,_=QFileDialog.getSaveFileName(self,'Save stripped copy','stripped.py','Python (*.py)')
        if path:
            try:
                with open(path,'x',encoding='utf-8',newline='\n') as stream:stream.write(self.report['source'])
            except OSError as exc:QMessageBox.warning(self,'Cannot save stripped copy',str(exc))
