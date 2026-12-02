"""Measured facts, confidence and a byte histogram, without interpreting code."""
import json
from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel, QTreeWidget, QTreeWidgetItem


class Histogram(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.values = [0]*256
        self.setMinimumHeight(130)
        self.setToolTip('Byte frequency: 00 on the left, FF on the right. High entropy does not prove encryption.')

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor('#101820'))
        peak = max(self.values, default=0) or 1
        width = max(1, self.width()-24)/256
        height = self.height()-36
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor('#73c9c2'))
        for byte, count in enumerate(self.values):
            h = height*count/peak
            painter.drawRect(QRectF(12+byte*width, 12+height-h, max(1,width), h))
        painter.setPen(QColor('#b9c9d5'))
        painter.drawText(12,self.height()-5,'00')
        painter.drawText(self.width()-26,self.height()-5,'FF')
        painter.drawText(QRectF(40,self.height()-23,self.width()-80,22),Qt.AlignCenter,'Byte histogram (256 values)')


class EvidenceView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        self.note = QLabel('Verified = measured bytes or validated structure. Guessed = heuristic. Unresolved = not established.')
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        self.table = QTreeWidget()
        self.table.setColumnCount(3)
        self.table.setHeaderLabels(['Field / evidence', 'Value', 'Confidence'])
        self.table.setColumnWidth(0,245)
        self.table.setColumnWidth(1,460)
        self.table.setWordWrap(True)
        layout.addWidget(self.table,1)
        self.histogram = Histogram()
        layout.addWidget(self.histogram)

    def set_entry(self, entry, detection=False):
        from ..core.blob_evidence import facts
        self.table.clear()
        if detection:
            value = json.loads(entry.source)
            histogram = value.get('file_measurements',{}).get('byte_histogram',[0]*256)
        else:
            measurement = entry.evidence or facts(entry.payload)
            value = {'analysis_confidence':entry.confidence, 'provenance':entry.provenance,
                     'measurements':measurement, 'notes':entry.notes}
            histogram = measurement['byte_histogram']
        self.histogram.values = histogram
        self.histogram.update()
        def add(parent, key, value, confidence='verified', depth=0):
            if key == 'byte_histogram':
                return
            if depth > 8:
                return
            if isinstance(value,dict):
                confidence = value.get('confidence',confidence)
                item = QTreeWidgetItem([key.replace('_',' '),'',confidence])
                parent.addChild(item) if isinstance(parent,QTreeWidgetItem) else parent.addTopLevelItem(item)
                for name,child in value.items():
                    add(item,name,child,confidence,depth+1)
                item.setExpanded(depth<1)
            elif isinstance(value,list):
                item = QTreeWidgetItem([key.replace('_',' '),f'{len(value)} items',confidence])
                parent.addChild(item) if isinstance(parent,QTreeWidgetItem) else parent.addTopLevelItem(item)
                for i,child in enumerate(value[:1200]):
                    add(item,str(i),child,confidence,depth+1)
            else:
                text = str(value)
                item = QTreeWidgetItem([key.replace('_',' '),text[:800],confidence])
                item.setToolTip(1,text)
                parent.addChild(item) if isinstance(parent,QTreeWidgetItem) else parent.addTopLevelItem(item)
        order = ('format','architecture','compiler','linker','toolchain','protector_status','packer_status','protector_and_packer_clues','detections') if detection else ()
        value = {key:value[key] for key in order if key in value} | {key:child for key,child in value.items() if key not in order}
        for key,child in value.items():
            add(self.table,key,child,'unresolved' if key in ('analysis_confidence','packer_status','key_status') else 'verified')
