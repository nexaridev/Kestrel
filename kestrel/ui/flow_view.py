from PySide6.QtCore import Qt, QPointF, QRectF, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QComboBox, QGraphicsView, QGraphicsScene, QGraphicsPathItem, QGraphicsItem,
    QPlainTextEdit, QFileDialog)
from PySide6.QtSvg import QSvgGenerator
from ..core.flow import control_flow, scopes
from ..core.flow_layout import layout_blocks
from ..core.explain import explain_graph
import textwrap


class Canvas(QGraphicsView):
    def wheelEvent(self, event):
        factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        if .015 <= self.transform().m11() * factor <= 3:
            self.scale(factor, factor)
        event.accept()


class FlowView(QWidget):
    block_picked = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        self.selector = QComboBox()
        self.selector.setMinimumWidth(200)
        self.selector.currentIndexChanged.connect(self._draw)
        self.presentation = QComboBox()
        self.presentation.addItems(["Plain English", "Bytecode"])
        self.presentation.currentIndexChanged.connect(self._draw)
        row.addWidget(self.selector, 1)
        row.addWidget(self.presentation)
        for label, callback in [("Overview", self.fit), ("Readable", self.readable), ("Export SVG", self.export_svg)]:
            button = QPushButton(label)
            button.clicked.connect(callback)
            row.addWidget(button)
        layout.addLayout(row)
        self.note = QLabel("Choose a module to inspect its control flow.")
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        self.scene = QGraphicsScene(self)
        self.canvas = Canvas(self.scene)
        self.canvas.setRenderHint(QPainter.Antialiasing)
        self.canvas.setDragMode(QGraphicsView.ScrollHandDrag)
        self.canvas.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.canvas.setBackgroundBrush(QColor("#0b1019"))
        self.scene.selectionChanged.connect(self._picked)
        layout.addWidget(self.canvas, 1)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setFont(QFont("Consolas", 10))
        self.details.setMaximumHeight(160)
        self.details.setPlaceholderText("Select a block for its full instructions. Cards show compact previews.")
        layout.addWidget(self.details)
        self._scopes = []
        self._entry = None
        self._blocks = {}
        self._items = {}
        self._explanations = {}

    def set_entry(self, entry):
        if self._entry is entry:
            return
        self._entry = entry
        self.selector.blockSignals(True)
        self.selector.clear()
        self._scopes = scopes(entry.code) if entry.code is not None else []
        for name, code in self._scopes:
            self.selector.addItem(name)
        self.selector.blockSignals(False)
        self._draw()

    def _picked(self):
        selected = self.scene.selectedItems()
        if not selected:
            return
        node = selected[0].data(0)
        if node not in self._blocks:
            return
        self.details.setPlainText("PLAIN ENGLISH (local, best effort)\n" + "\n".join(self._explanations.get(node, [])) + "\n\nBYTECODE\n" + "\n".join(self._lines(self._blocks[node])))
        self.block_picked.emit(node)

    def fit(self):
        if self.scene.items():
            self.canvas.fitInView(self.scene.itemsBoundingRect().adjusted(-35, -35, 35, 35), Qt.KeepAspectRatio)

    def readable(self):
        self.canvas.resetTransform()
        self.canvas.scale(.9, .9)
        selected = self.scene.selectedItems()
        item = selected[0] if selected else next(iter(self._items.values()), None)
        if item:
            self.canvas.centerOn(item)

    def export_svg(self):
        if not self.scene.items():
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export static flow diagram", "flow.svg", "SVG diagram (*.svg)")
        if path:
            self.save_svg(path if path.lower().endswith('.svg') else path + '.svg')

    def save_svg(self, path):
        bounds = self.scene.itemsBoundingRect().adjusted(-30, -30, 30, 30)
        generator = QSvgGenerator()
        generator.setFileName(str(path))
        generator.setSize(bounds.size().toSize())
        generator.setViewBox(QRectF(0, 0, bounds.width(), bounds.height()))
        generator.setTitle("Kestrel static bytecode flow")
        painter = QPainter(generator)
        painter.fillRect(generator.viewBoxF(), QColor("#0b1019"))
        self.scene.render(painter, generator.viewBoxF(), bounds)
        painter.end()

    def _lines(self, block):
        return [f"BLOCK {block['id']:04d}"] + [f"{i['offset']:04d}  {i['opname']} {i['argument']}" for i in block['instructions']]

    def _draw(self):
        self.scene.clear()
        self._items = {}
        self._blocks = {}
        self.details.clear()
        if not self._scopes:
            self.note.setText("Graph unavailable: compatible Python bytecode is required. Hex and raw strings remain available.")
            return
        name, code = self._scopes[max(0, self.selector.currentIndex())]
        try:
            graph = control_flow(code)
        except (ValueError, TypeError, IndexError) as exc:
            self.note.setText(f"Cannot decode this scope: {exc}")
            return
        if len(graph['blocks']) > 400:
            self.note.setText("Scope exceeds the 400-block display limit. Select a smaller function or export through the CLI.")
            return
        self.note.setText(f"{len(graph['blocks'])} blocks · {len(graph['edges'])} edges | Scroll: zoom · drag: pan · select: full instructions | blue: branch · teal: next · amber: exception")
        positions = layout_blocks(graph)
        self._blocks = {block['id']: block for block in graph['blocks']}
        self._explanations = explain_graph(code, graph)
        for block in graph['blocks']:
            x, y = positions[block['id']]
            shape = QPainterPath()
            shape.addRoundedRect(0, 0, 320, 180, 12, 12)
            card = QGraphicsPathItem(shape)
            card.setPos(x, y)
            card.setBrush(QColor("#152233"))
            card.setPen(QPen(QColor("#426781"), 1.5))
            card.setFlag(QGraphicsItem.ItemIsSelectable)
            card.setData(0, block['id'])
            self.scene.addItem(card)
            self._items[block['id']] = card
            if self.presentation.currentIndex() == 0:
                lines = [f"BLOCK {block['id']:04d} · explanation"]
                for sentence in self._explanations[block['id']]:
                    lines.extend(textwrap.wrap(sentence, width=42))
            else:
                lines = self._lines(block)
            # Preserve the terminator in the preview and put the full listing below.
            preview = lines if len(lines) <= 7 else lines[:5] + [f"… {len(lines) - 6} more lines; select block …", lines[-1]]
            text = self.scene.addText("\n".join(line[:43] for line in preview), QFont("Consolas", 9))
            text.setDefaultTextColor(QColor("#c9e6ed"))
            text.setParentItem(card)
            text.setPos(12, 12)
            text.setAcceptedMouseButtons(Qt.NoButton)
            card.setToolTip("\n".join(self._explanations[block['id']]))
        for index, edge in enumerate(graph['edges']):
            x1, y1 = positions[edge['source']]
            x2, y2 = positions[edge['target']]
            path = QPainterPath()
            if y2 > y1:
                start, end = QPointF(x1 + 160, y1 + 180), QPointF(x2 + 160, y2)
                path.moveTo(start)
                middle = (start.y() + end.y()) / 2
                path.cubicTo(QPointF(start.x(), middle), QPointF(end.x(), middle), end)
                arrow_points = [end, end + QPointF(-5, -10), end + QPointF(5, -10)]
            else:
                start, end = QPointF(x1 + 320, y1 + 100), QPointF(x2 + 320, y2 + 70)
                path.moveTo(start)
                lane = max(start.x(), end.x()) + 30 + index % 4 * 12
                path.cubicTo(QPointF(lane, start.y()), QPointF(lane, end.y()), end)
                arrow_points = [end, end + QPointF(10, -5), end + QPointF(10, 5)]
            color = QColor({"exception": "#e7b96a", "branch": "#83aafa", "jump": "#83aafa"}.get(edge['kind'], "#65cabb"))
            pen = QPen(color, 2)
            if edge['kind'] == 'exception':
                pen.setStyle(Qt.DashLine)
            item = self.scene.addPath(path, pen)
            item.setToolTip(f"{edge['source']} → {edge['target']}: {edge['kind']}")
            item.setZValue(-1)
            self.scene.addPolygon(QPolygonF(arrow_points), QPen(color), color)
        self.scene.setSceneRect(self.scene.itemsBoundingRect().adjusted(-40, -40, 40, 40))
        self.readable()
