from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QRadialGradient
from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton


class Welcome(QWidget):
    def __init__(self, open_file, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(70, 40, 70, 60)
        layout.setSpacing(18)
        layout.addStretch(2)
        for text, name in [("K", "welcomeMark"), ("A closer look inside.", "welcomeTitle"),
                           ("Explore Python applications. Recover what matters.", "welcomeSubtitle")]:
            label = QLabel(text)
            if name == "welcomeMark":
                label.setPixmap(QIcon(str(Path(__file__).parent / "assets" / "kestrel.svg")).pixmap(82, 82))
            label.setObjectName(name)
            label.setAlignment(Qt.AlignCenter)
            layout.addWidget(label)
        row = QHBoxLayout()
        row.addStretch()
        button = QPushButton("Open a package    ↗")
        button.setObjectName("primary")
        button.setMinimumSize(220, 48)
        button.clicked.connect(lambda checked=False: open_file())
        row.addWidget(button)
        row.addStretch()
        layout.addLayout(row)
        label = QLabel("PyInstaller  ·  ZIPAPP  ·  PEX  ·  PYC  ·  Lua / LUAC  ·  .NET")
        label.setObjectName("welcomeSubtitle")
        label.setAlignment(Qt.AlignCenter)
        layout.addWidget(label)
        layout.addStretch(1)
        cards = QHBoxLayout()
        for title, detail in [("01  Explore", "Modules, resources and metadata"),
                              ("02  Understand", "Source, bytecode and strings"),
                              ("03  Rework", "Save Python and build a new app")]:
            card = QWidget()
            card.setObjectName("welcomeCard")
            box = QVBoxLayout(card)
            box.setContentsMargins(20, 20, 20, 20)
            box.addWidget(QLabel(title))
            note = QLabel(detail)
            note.setObjectName("welcomeSubtitle")
            note.setWordWrap(True)
            box.addWidget(note)
            cards.addWidget(card)
        layout.addLayout(cards)
        layout.addStretch(1)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#090b10"))
        glow = QRadialGradient(self.width() * .55, self.height() * 1.2, self.width() * .7)
        glow.setColorAt(0, QColor("#183744"))
        glow.setColorAt(.5, QColor("#101d30"))
        glow.setColorAt(1, QColor("#090b10"))
        painter.fillRect(self.rect(), glow)
