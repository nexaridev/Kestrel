from __future__ import annotations

import re

from PySide6.QtCore import QRect, QSize, Qt, Signal
from PySide6.QtGui import (QColor, QFont, QFontDatabase, QPainter,
                           QSyntaxHighlighter, QTextCharFormat, QTextFormat, QTextCursor)
from PySide6.QtWidgets import QPlainTextEdit, QTextEdit, QWidget, QToolTip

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
        if language == 'c':
            keywords = 'int char short long float double void unsigned signed struct class const static return if else switch case break continue while for do typedef union enum public private protected new delete null true false'.split()
        elif language == 'javascript':
            keywords = 'function const let var return if else switch case break continue while for do class extends new import from export default async await try catch finally throw true false null undefined interface type'.split()
        self.rules = [(re.compile(r"\b" + k + r"\b"), kw) for k in keywords]

        st = QTextCharFormat(); st.setForeground(QColor("#8fbf6b"))
        self.rules.append((re.compile(r'"[^"\n]*"|\'[^\'\n]*\''), st))

        cm = QTextCharFormat(); cm.setForeground(QColor("#6b7280")); cm.setFontItalic(True)
        self.rules.append((re.compile(r'--[^\n]*' if language == 'lua' else r'//[^\n]*' if language in ('c', 'javascript') else r"#[^\n]*"), cm))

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
        self.setMouseTracking(True)

    def sizeHint(self) -> QSize:
        return QSize(self.editor.gutter_width(), 0)

    def paintEvent(self, event) -> None:
        self.editor.paint_gutter(event)

    def mousePressEvent(self, event):
        cursor = self.editor.cursorForPosition(event.position().toPoint())
        self.editor.setTextCursor(cursor)
        self.editor.toggle_fold()

    def mouseMoveEvent(self, event):
        import html
        cursor = self.editor.cursorForPosition(event.position().toPoint())
        comment = self.editor.line_comments.get(cursor.blockNumber()+1)
        if comment:
            QToolTip.showText(event.globalPosition().toPoint(), '<pre>' + html.escape(comment) + '</pre>', self)


class CodeView(QPlainTextEdit):
    symbol_clicked = Signal(str)
    rename_requested = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        self.gutter = _Gutter(self)
        self.highlighter = Highlighter(self.document())
        self.blockCountChanged.connect(self._update_width)
        self.updateRequest.connect(self._update_gutter)
        self.cursorPositionChanged.connect(self.highlight_symbols)
        self._folds = set()
        self.line_comments = {}
        self.dim_lines = set()
        self.search_term = ''
        self.constant_resolver = None
        self.setMouseTracking(True)
        self._update_width()

    def setPlainText(self, text):
        if hasattr(self, '_folds'):
            self._folds.clear()
        super().setPlainText(text)

    def identifier(self, cursor=None):
        cursor = QTextCursor(cursor or self.textCursor())
        selected = cursor.selectedText()
        if re.fullmatch(r'[\w$]+', selected or ''):
            return selected
        original = QTextCursor(cursor)
        cursor.select(QTextCursor.WordUnderCursor)
        word = cursor.selectedText()
        if not re.fullmatch(r'[\w$]+', word or '') and original.position() > 0:
            original.movePosition(QTextCursor.PreviousCharacter)
            original.select(QTextCursor.WordUnderCursor)
            word = original.selectedText()
        return word

    def set_search_term(self, text):
        self.search_term = text
        self.highlight_symbols()

    def highlight_symbols(self):
        if not hasattr(self, 'search_term'):
            return
        text = self.toPlainText()
        selections = []
        wide = any(ord(c) > 0xffff for c in text)
        def position(index):
            return len(text[:index].encode('utf-16-le'))//2 if wide else index
        word = self.identifier()
        if self.highlighter.language in ('c', 'javascript') and re.fullmatch(r'[A-Za-z_]\w*', word or ''):
            from ..core.language_backends import TOKEN
            for token in TOKEN.finditer(text[:500000]):
                if token[0] == word:
                    selection = QTextEdit.ExtraSelection()
                    cursor = QTextCursor(self.document()); cursor.setPosition(position(token.start())); cursor.setPosition(position(token.end()), QTextCursor.KeepAnchor)
                    selection.cursor = cursor
                    write = bool(re.match(r'\s*(?:=(?!=)|\+=|-=|\+\+|--)', text[token.end():token.end()+12]))
                    selection.format.setBackground(QColor('#4b3b21' if write else '#173e50'))
                    selections.append(selection)
        if self.search_term:
            for match in list(re.finditer(re.escape(self.search_term), text, re.I))[:2000]:
                selection = QTextEdit.ExtraSelection(); cursor = QTextCursor(self.document())
                cursor.setPosition(position(match.start())); cursor.setPosition(position(match.end()), QTextCursor.KeepAnchor)
                selection.cursor = cursor; selection.format.setBackground(QColor('#624b22')); selections.append(selection)
        for line in self.dim_lines:
            block = self.document().findBlockByNumber(line-1)
            if block.isValid():
                selection = QTextEdit.ExtraSelection(); cursor = QTextCursor(block); cursor.select(QTextCursor.LineUnderCursor)
                selection.cursor = cursor; selection.format.setForeground(QColor('#596475')); selections.append(selection)
        if self.highlighter.language in ('c', 'javascript') and len(text) < 500000:
            from ..core.native_patch import LEXER
            point = self.textCursor().position()
            if wide:
                point = len(text.encode('utf-16-le')[:point*2].decode('utf-16-le', 'ignore'))
            stack, pairs = [], []
            for token in LEXER.finditer(text):
                if token[0] == '{':stack.append(token.start())
                elif token[0] == '}' and stack:pairs.append((stack.pop(), token.start()))
            enclosing = [(a,b) for a,b in pairs if a <= point <= b]
            if enclosing:
                for index in min(enclosing, key=lambda p:p[1]-p[0]):
                    selection = QTextEdit.ExtraSelection(); cursor = QTextCursor(self.document())
                    cursor.setPosition(position(index)); cursor.setPosition(position(index+1), QTextCursor.KeepAnchor)
                    selection.cursor = cursor; selection.format.setBackground(QColor('#3d4b68')); selections.append(selection)
        self.setExtraSelections(selections[:3000])

    def toggle_fold(self):
        if self.highlighter.language not in ('c', 'javascript'):
            return
        from ..core.native_patch import LEXER
        text, stack, pairs = self.toPlainText(), [], []
        for token in LEXER.finditer(text):
            if token[0] == '{':
                stack.append(text.count('\n', 0, token.start()))
            elif token[0] == '}' and stack:
                pairs.append((stack.pop(), text.count('\n', 0, token.start())))
        line = self.textCursor().blockNumber()
        choices = [(a, b) for a, b in pairs if a <= line <= b or a == line + 1]
        if not choices:
            return
        pair = min(choices, key=lambda p: p[1]-p[0])
        folded = pair not in self._folds
        if folded:
            self._folds.add(pair)
        else:
            self._folds.remove(pair)
        for number in range(self.document().blockCount()):
            self.document().findBlockByNumber(number).setVisible(not any(a < number < b for a,b in self._folds))
        self.document().markContentsDirty(0, self.document().characterCount())
        self.viewport().update(); self.gutter.update()

    def unfold_all(self):
        block = self.document().begin()
        while block.isValid():
            block.setVisible(True); block = block.next()
        self._folds.clear()
        self.document().markContentsDirty(0, self.document().characterCount()); self.viewport().update()

    def mousePressEvent(self, event):
        if event.modifiers() & Qt.ControlModifier and self.highlighter.language == 'c':
            self.symbol_clicked.emit(self.identifier(self.cursorForPosition(event.position().toPoint())))
            return
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self, event):
        super().mouseDoubleClickEvent(event)
        word = self.identifier()
        if self.highlighter.language == 'c' and self.isReadOnly() and re.fullmatch(r'[A-Za-z_]\w*', word):
            self.rename_requested.emit(word)

    def mouseMoveEvent(self, event):
        super().mouseMoveEvent(event)
        word = self.identifier(self.cursorForPosition(event.position().toPoint()))
        if len(word) <= 20 and re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|\d+)', word):
            import html
            value = int(word, 16 if word.lower().startswith('0x') else 10)
            if value.bit_length() <= 64:
                tip = f'Decimal: {value}\nHex: {value:#x}\nBinary: {value:#b}'
                raw = value.to_bytes(max(1, (value.bit_length()+7)//8), 'little')
                tip += '\nLittle-endian ASCII: ' + repr(raw.decode('ascii', 'backslashreplace'))
                if self.constant_resolver:
                    extra = self.constant_resolver(value)
                    if extra:
                        tip += '\n' + extra
                QToolTip.showText(event.globalPosition().toPoint(), '<pre>' + html.escape(tip) + '</pre>', self)

    def paintEvent(self, event):
        super().paintEvent(event)
        if self.highlighter.language not in ('c', 'javascript'):
            return
        painter = QPainter(self.viewport()); painter.setPen(QColor('#26303b'))
        block = self.firstVisibleBlock()
        space = self.fontMetrics().horizontalAdvance(' ')
        while block.isValid():
            rectangle = self.blockBoundingGeometry(block).translated(self.contentOffset())
            if rectangle.top() > event.rect().bottom():
                break
            if block.isVisible():
                indent = len(block.text()) - len(block.text().lstrip(' '))
                for column in range(2, min(indent, 8)+1, 2):
                    x = int(self.contentOffset().x() + column * space)
                    painter.drawLine(x, int(rectangle.top()), x, int(rectangle.bottom()))
            block = block.next()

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
                if number + 1 in self.line_comments:
                    painter.setBrush(QColor('#e7c66a')); painter.drawEllipse(2, int(top)+4, 4, 4)
                painter.drawText(0, int(top), self.gutter.width() - 6,
                                 self.fontMetrics().height(), Qt.AlignRight, str(number + 1))
            top += self.blockBoundingRect(block).height()
            block = block.next()
            number += 1
