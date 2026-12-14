"""Background export progress; closing the workbench never executes exported files."""
from dataclasses import replace
from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal, Slot, Qt
from PySide6.QtWidgets import QDialog, QVBoxLayout, QLabel, QProgressBar, QPushButton


class ExportSignals(QObject):
    progress=Signal(str)
    done=Signal(object)
    error=Signal(str)


class ExportTask(QRunnable):
    def __init__(self,result,directory,options):
        super().__init__()
        self.result=replace(result,entries=[replace(e) for e in result.entries],warnings=list(result.warnings))
        self.directory,self.options=directory,options
        self.signals=ExportSignals()

    def run(self):
        from ..core.project_export import export_project
        try:
            report=export_project(self.result,self.directory,progress=self.signals.progress.emit,**self.options)
            self.signals.done.emit(report)
        except Exception as exc:
            self.signals.error.emit(f'{type(exc).__name__}: {exc}')


class ExportDialog(QDialog):
    def __init__(self,result,directory,options,parent=None):
        super().__init__(parent)
        self.setWindowTitle('Extract project' if options['mode']=='source' else 'Extract PYC / PYZ / Lua / LUAC')
        self.resize(640,220)
        self.busy=True
        layout=QVBoxLayout(self)
        self.label=QLabel('Preparing export…');self.label.setWordWrap(True)
        self.label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(self.label)
        self.progress=QProgressBar();self.progress.setRange(0,0);layout.addWidget(self.progress)
        self.close_button=QPushButton('Close');self.close_button.setEnabled(False)
        self.close_button.clicked.connect(self.accept);layout.addWidget(self.close_button)
        self.task=ExportTask(result,directory,options)
        self.task.signals.progress.connect(self.update_progress)
        self.task.signals.done.connect(self.completed)
        self.task.signals.error.connect(self.failed)
        QThreadPool.globalInstance().start(self.task)

    @Slot(str)
    def update_progress(self,text):
        self.label.setText(text)

    @Slot(object)
    def completed(self,report):
        self.busy=False
        self.progress.setRange(0,1);self.progress.setValue(1)
        self.close_button.setEnabled(True)
        self.label.setText(f"Extracted {report['exported_files']} files to:\n{report['directory']}\n\n"
                           f"{report['unresolved_entries']} unresolved entries. See kestrel-export.json for details.\nOpen this folder in VS Code or another IDE.")

    @Slot(str)
    def failed(self,message):
        self.busy=False
        self.progress.setRange(0,1);self.progress.setValue(0)
        self.close_button.setEnabled(True);self.label.setText('Export failed: '+message)

    def reject(self):
        if not self.busy:super().reject()

    def closeEvent(self,event):
        if self.busy:event.ignore()
        else:super().closeEvent(event)
