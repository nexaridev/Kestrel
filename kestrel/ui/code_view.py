from __future__ import annotations

import re

from PySide6.QtCore import QRect, QSize, Qt
from PySide6.QtGui import (QColor, QFont, QFontDatabase, QPainter,
                           QSyntaxHighlighter, QTextCharFormat, QTextFormat)
from PySide6.QtWidgets import QPlainTextEdit, QTextEdit, QWidget

_KEYWORDS = ("def class return if elif else for while try except finally with as "
             "import from pass raise lambda yield global nonlocal del assert break "
             "continue in is not and or None True False async await match case").split()


class Highlighter(QSyntaxHighlighter):
    def __init__(self, doc):
        super().__init__(doc)
        self.language = None
        self.set_language('python')

    def set_language(self, language):
        if self.language == language:
            return
        self.language = language
        kw = QTextCharFormat(); kw.setForeground(QColor("#c792ea")); kw.setFontWeight(QFont.Bold)
        keywords = 'and break do else elseif end false for function goto if in local nil not or repeat return then true until while'.split() if language == 'lua' else _KEYWORDS
        self.rules = [(re.compile(r"\b" + k + r"\b"), kw) for k in keywords]

        st = QTextCharFormat(); st.setForeground(QColor("#8fbf6b"))
        self.rules.append((re.compile(r'"[^"\n]*"|\'[^\'\n]*\''), st))

        cm = QTextCharFormat(); cm.setForeground(QColor("#6b7280")); cm.setFontItalic(True)
        self.rules.append((re.compile(r'--[^\n]*' if language == 'lua' else r"#[^\n]*"), cm))

        num = QTextCharFormat(); num.setForeground(QColor("#e0a458"))
        self.rules.append((re.compile(r"\b\d+(\.\d+)?\b"), num))
        self.rehighlight()

    def highlightBlock(self, text: str) -> None:
        for pattern, fmt in self.rules:
            for m in pattern.finditer(text):
                self.setFormat(m.start(), m.end() - m.start(), fmt)


class _Gutter(QWidget):
    def __init__(self, editor: "CodeView"):
        super().__init__(editor)
        self.editor = editor

    def sizeHint(self) -> QSize:
        return QSize(self.editor.gutter_width(), 0)

    def paintEvent(self, event) -> None:
        self.editor.paint_gutter(event)


class CodeView(QPlainTextEdit):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        self.gutter = _Gutter(self)
        self.highlighter = Highlighter(self.document())
        self.blockCountChanged.connect(self._update_width)
        self.updateRequest.connect(self._update_gutter)
        self._update_width()

    def gutter_width(self) -> int:
        digits = max(3, len(str(max(1, self.blockCount()))))
        return 12 + self.fontMetrics().horizontalAdvance("9") * digits

    def _update_width(self, *_):
        self.setViewportMargins(self.gutter_width(), 0, 0, 0)

    def _update_gutter(self, rect: QRect, dy: int) -> None:
        if dy:
            self.gutter.scroll(0, dy)
        else:
            self.gutter.update(0, rect.y(), self.gutter.width(), rect.height())
        if rect.contains(self.viewport().rect()):
            self._update_width()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        cr = self.contentsRect()
        self.gutter.setGeometry(QRect(cr.left(), cr.top(), self.gutter_width(), cr.height()))

    def paint_gutter(self, event) -> None:
        painter = QPainter(self.gutter)
        painter.fillRect(event.rect(), QColor("#11161d"))
        painter.setPen(QColor("#5b6573"))
        block = self.firstVisibleBlock()
        number = block.blockNumber()
        top = self.blockBoundingGeometry(block).translated(self.contentOffset()).top()
        while block.isValid() and top <= event.rect().bottom():
            if block.isVisible() and top + self.blockBoundingRect(block).height() >= event.rect().top():
                painter.drawText(0, int(top), self.gutter.width() - 6,
                                 self.fontMetrics().height(), Qt.AlignRight, str(number + 1))
            top += self.blockBoundingRect(block).height()
            block = block.next()
            number += 1
