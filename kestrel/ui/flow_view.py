from PySide6.QtCore import Qt, QPointF, QRectF, Signal
from PySide6.QtGui import QAction, QColor, QFont, QPainter, QPainterPath, QPainterPathStroker, QPen, QPolygonF
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QComboBox, QGraphicsView, QGraphicsScene, QGraphicsPathItem, QGraphicsItem,
    QPlainTextEdit, QFileDialog, QSplitter, QCheckBox)
from PySide6.QtSvg import QSvgGenerator
from ..core.flow import control_flow, scopes
from ..core.flow_layout import layout_blocks
from ..core.explain import explain_graph
import textwrap


BLOCK_COLORS = {
    "Exception": ("#4b252e", "#ff8793"),
    "Loop": ("#194d36", "#7de3a9"),
    "Condition": ("#1c3e65", "#91bcff"),
    "Call": ("#44305e", "#cfabff"),
    "Return": ("#174c52", "#79dfe7"),
    "Data": ("#4c3c20", "#e9c575"),
    "Bookkeeping": ("#2b303a", "#a1adbd"),
}


def block_style(block):
    if block.get('category') in BLOCK_COLORS:
        category = block['category']
        return category, *BLOCK_COLORS[category]
    operations = {item["opname"] for item in block["instructions"]}
    label = block.get("label", "")
    if operations & {"PUSH_EXC_INFO", "CHECK_EXC_MATCH", "CHECK_EG_MATCH", "POP_EXCEPT", "RERAISE", "RAISE_VARARGS"} or label.startswith("except "):
        category = "Exception"
    elif operations & {"FOR_ITER", "GET_ITER", "GET_AITER", "GET_ANEXT", "END_ASYNC_FOR", 'FORLOOP','FORPREP','TFORLOOP','TFORCALL','TFORPREP'}:
        category = "Loop"
    elif any("JUMP" in name and "IF" in name for name in operations) or operations & {'EQ','LT','LE','EQK','EQI','LTI','LEI','GTI','GEI','TEST','TESTSET'}:
        category = "Condition"
    elif any(name.startswith("CALL") for name in operations):
        category = "Call"
    elif any(name.startswith("RETURN") for name in operations):
        category = "Return"
    elif operations <= {"NOP", "RESUME", "CACHE", "EXTENDED_ARG", "COPY_FREE_VARS"}:
        category = "Bookkeeping"
    else:
        category = "Data"
    fill, border = BLOCK_COLORS[category]
    return category, fill, border


class EdgeItem(QGraphicsPathItem):
    def __init__(self,path,arrow):
        super().__init__(path)
        self.arrow=arrow
        self.setFlag(QGraphicsItem.ItemIsSelectable)
        self.setCursor(Qt.PointingHandCursor)

    def shape(self):
        stroker=QPainterPathStroker()
        stroker.setWidth(14)
        hit=stroker.createStroke(self.path())
        polygon=QPainterPath()
        polygon.addPolygon(self.arrow)
        return hit.united(polygon)


class Canvas(QGraphicsView):
    def wheelEvent(self, event):
        factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        if .015 <= self.transform().m11() * factor <= 3:
            self.scale(factor, factor)
        event.accept()


class FlowView(QWidget):
    block_picked = Signal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        self.selector = QComboBox()
        self.selector.setMinimumWidth(200)
        self.selector.setEditable(True)
        self.selector.setInsertPolicy(QComboBox.NoInsert)
        self.selector.setToolTip('Search or choose a function. Each function has its own control-flow graph.')
        self.selector.currentIndexChanged.connect(self._draw)
        self.presentation = QComboBox()
        self.presentation.addItems(["Plain English", "Bytecode"])
        self.presentation.currentIndexChanged.connect(self._draw)
        row.addWidget(self.selector, 1)
        row.addWidget(self.presentation)
        self.segmented = QCheckBox('Split long blocks')
        self.segmented.setChecked(True)
        self.segmented.setToolTip('Split long straight-line blocks at source-line boundaries for readability. Added connections mean execution continues; they are not new branches.')
        self.segmented.toggled.connect(self._draw)
        row.addWidget(self.segmented)
        for label, callback in [("Overview", self.fit), ("Readable", self.readable), ("Export SVG", self.export_svg)]:
            button = QPushButton(label)
            button.clicked.connect(callback)
            row.addWidget(button)
        layout.addLayout(row)
        self.note = QLabel("Choose a module to inspect its control flow.")
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        self.color_legend = QLabel("Blocks: red exception · blue condition · green loop · purple call · cyan return · amber data · gray bookkeeping")
        self.color_legend.setWordWrap(True)
        layout.addWidget(self.color_legend)
        self.scene = QGraphicsScene(self)
        self.canvas = Canvas(self.scene)
        self.canvas.setRenderHint(QPainter.Antialiasing)
        self.canvas.setDragMode(QGraphicsView.ScrollHandDrag)
        self.canvas.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.canvas.setBackgroundBrush(QColor("#0b1019"))
        self.show_help_action = QAction("Show graph help", self)
        self.show_help_action.setCheckable(True)
        self.show_help_action.setChecked(True)
        self.show_help_action.toggled.connect(self.note.setVisible)
        self.show_help_action.toggled.connect(self.color_legend.setVisible)
        for surface in (self, self.note, self.color_legend, self.canvas):
            surface.setContextMenuPolicy(Qt.ActionsContextMenu)
            surface.addAction(self.show_help_action)
        self.scene.selectionChanged.connect(self._picked)
        self.output_splitter = QSplitter(Qt.Vertical)
        self.output_splitter.setChildrenCollapsible(False)
        self.output_splitter.setHandleWidth(7)
        self.output_splitter.addWidget(self.canvas)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setFont(QFont("Consolas", 10))
        self.details.setMinimumHeight(75)
        self.details.setPlaceholderText("Select a block for its instructions, or an arrow to explain the path.")
        self.output_splitter.addWidget(self.details)
        self.output_splitter.setStretchFactor(0, 3)
        self.output_splitter.setStretchFactor(1, 1)
        self.output_splitter.setSizes([480, 180])
        layout.addWidget(self.output_splitter, 1)
        self._scopes = []
        self._entry = None
        self._blocks = {}
        self._items = {}
        self._explanations = {}
        self._edges = {}

    def set_entry(self, entry):
        if self._entry is entry:
            return
        self._entry = entry
        self.color_legend.setText('Nodes: purple static call targets · function boundaries guessed · import names from PE table' if entry.content_type=='native-graph' else 'Blocks: red exception · blue condition · green loop · purple call · cyan return · amber data · gray bookkeeping')
        self.presentation.setItemText(1,'Static targets' if entry.content_type=='native-graph' else 'Bytecode')
        if entry.content_type == 'native-cfg':
            self.color_legend.setText('Native flow: blue condition · cyan terminal block · amber data · inferred static analysis')
            self.presentation.setItemText(1, 'Native instructions')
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
        for node_id, card in self._items.items():
            _, _, border = block_style(self._blocks[node_id])
            card.setPen(QPen(QColor(border),2))
        if isinstance(node,str) and node in self._edges:
            edge=self._edges[node]
            for endpoint in (edge['source'],edge['target']):
                self._items[endpoint].setPen(QPen(QColor("#f5dc90"),3))
            self.details.setPlainText(edge['explanation'])
            return
        if node not in self._blocks:
            return
        self._items[node].setPen(QPen(QColor("#ffffff"),3))
        native = self._entry is not None and self._entry.content_type in ('native-graph', 'native-cfg')
        self.details.setPlainText(("NATIVE ANALYSIS (static; inferred control flow)\n" if native else "PLAIN ENGLISH (local, best effort)\n") + "\n".join(self._explanations.get(node, [])) + ("\n\nSTATIC TARGETS\n" if native else "\n\nBYTECODE\n") + "\n".join(self._lines(self._blocks[node])))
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
        if self._entry and self._entry.content_type == 'native-cfg':
            return [block['label']] + [i['opname'] for i in block['instructions']]
        return [f"BLOCK {block['id']:04d}"] + [f"{i['offset']:04d}  {i['opname']} {i['argument']}" for i in block['instructions']]

    def _draw(self):
        self.scene.clear()
        self._items = {}
        self._blocks = {}
        self._edges = {}
        self.details.clear()
        if not self._scopes:
            self.note.setText("Graph unavailable: compatible Python bytecode is required. Hex and raw strings remain available.")
            return
        name, code = self._scopes[max(0, self.selector.currentIndex())]
        try:
            import types
            graph = control_flow(code, max_block_instructions=24 if self.segmented.isChecked() and isinstance(code, types.CodeType) else None)
        except (ValueError, TypeError, IndexError) as exc:
            self.note.setText(f"Cannot decode this scope: {exc}")
            return
        if len(graph['blocks']) > 400:
            self.note.setText("Scope exceeds the 400-block display limit. Select a smaller function or export through the CLI.")
            return
        self.note.setText(f"{len(graph['blocks'])} blocks · {len(graph['edges'])} edges | Scroll: zoom · drag: pan · select: full instructions | red: exception · blue: branch · green: next · yellow: jump · purple: resume")
        if self._scopes and name == '<module>':
            self.note.setText(f"Module setup · {len(self._scopes)-1} nested functions/scopes in the selector above. This graph shows top-level execution only. " + self.note.text())
        if self.segmented.isChecked() and self._entry.content_type not in ('native-graph', 'native-cfg'):
            self.note.setText(self.note.text() + ' | Long blocks are split into display segments; green links continue the same path.')
        if self._entry.content_type=='native-graph':
            self.note.setText(f"{len(graph['blocks'])} nodes · {len(graph['edges'])} call relations | Function boundaries guessed; static targets only; buffer dataflow unresolved. Select nodes or arrows for evidence.")
        positions = layout_blocks(graph)
        self._blocks = {block['id']: block for block in graph['blocks']}
        self._explanations = {b['id']:b['explanation'] for b in graph['blocks']}
        for block in graph['blocks']:
            x, y = positions[block['id']]
            shape = QPainterPath()
            shape.addRoundedRect(0, 0, 320, 180, 12, 12)
            card = QGraphicsPathItem(shape)
            card.setPos(x, y)
            category, fill, border = block_style(block)
            card.setBrush(QColor(fill))
            card.setPen(QPen(QColor(border), 2))
            card.setFlag(QGraphicsItem.ItemIsSelectable)
            card.setData(0, block['id'])
            self.scene.addItem(card)
            self._items[block['id']] = card
            if self.presentation.currentIndex() == 0:
                lines = textwrap.wrap(block["label"], width=42)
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
            card.setToolTip(category + " block\n" + "\n".join(self._explanations[block['id']]))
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
            color = QColor({"exception": "#f07178", "branch": "#83aafa", "jump": "#e7c66a", "resume": "#c792ea"}.get(edge['kind'], "#69cc98"))
            pen = QPen(color, 2)
            if edge['kind'] == 'exception':
                pen.setStyle(Qt.DashLine)
            item = EdgeItem(path,QPolygonF(arrow_points))
            item.setPen(pen)
            key=f"edge:{index}"
            item.setData(0,key)
            self._edges[key]=edge
            self.scene.addItem(item)
            item.setToolTip(edge['explanation'])
            item.setZValue(-1)
            from PySide6.QtWidgets import QGraphicsPolygonItem
            arrow=QGraphicsPolygonItem(QPolygonF(arrow_points),item)
            arrow.setPen(QPen(color))
            arrow.setBrush(color)
            arrow.setAcceptedMouseButtons(Qt.NoButton)
        self.scene.setSceneRect(self.scene.itemsBoundingRect().adjusted(-40, -40, 40, 40))
        self.readable()
