"""In-memory audio preview. Playback always requires an explicit click."""
from PySide6.QtCore import QBuffer, QIODevice
from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel


class AudioPreview(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        self.info = QLabel('Select an audio asset. Playback does not start automatically.')
        self.info.setWordWrap(True)
        layout.addWidget(self.info)
        buttons = QHBoxLayout()
        self.play = QPushButton('Play')
        self.stop = QPushButton('Stop')
        buttons.addWidget(self.play)
        buttons.addWidget(self.stop)
        layout.addLayout(buttons)
        layout.addStretch()
        self.buffer = None
        self.player = None
        try:
            from PySide6.QtMultimedia import QMediaPlayer, QAudioOutput
            self.player = QMediaPlayer(self)
            self.output = QAudioOutput(self)
            self.output.setVolume(0.5)
            self.player.setAudioOutput(self.output)
            self.player.errorOccurred.connect(self._error)
            self.play.clicked.connect(self.player.play)
            self.stop.clicked.connect(self.player.stop)
        except ImportError:
            self.info.setText('Audio playback is unavailable in this installation. Export the original asset to listen to it.')
            self.play.setEnabled(False)
            self.stop.setEnabled(False)

    def _error(self, *_):
        self.info.setText('Audio decoder: ' + self.player.errorString() + '. You can export the original bytes.')

    def pause(self):
        if self.player:
            self.player.stop()

    def set_entry(self, entry):
        if not self.player:
            return
        self.player.stop()
        self.player.setSourceDevice(None)
        if self.buffer:
            self.buffer.close()
            self.buffer.deleteLater()
        self.buffer = QBuffer(self)
        self.buffer.setData(entry.payload)
        self.buffer.open(QIODevice.ReadOnly)
        self.player.setSourceDevice(self.buffer)
        self.info.setText(f'{entry.name}\n{len(entry.payload):,} bytes. Click Play to listen. Supported codecs depend on the installed Qt multimedia backend.')
