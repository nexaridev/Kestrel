"""Render a bounded SVG without external resource references."""
import re
from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QImage, QPainter


def render_svg(payload):
    if len(payload) > 8 << 20:
        return QImage()
    # Archive assets must never resolve local files or remote resources.
    if re.search(rb'<!\s*(?:DOCTYPE|ENTITY)', payload, re.I):
        return QImage()
    if any(not value.startswith(b'#') for value in re.findall(rb'(?:href|src)\s*=\s*[\"\']([^\"\']*)', payload, re.I)):
        return QImage()
    if re.search(rb'@import', payload, re.I):
        return QImage()
    for value in re.findall(rb'url\s*\(([^)]*)\)', payload, re.I):
        if not value.strip().strip(b'\"\'').startswith(b'#'):
            return QImage()
    from PySide6.QtSvg import QSvgRenderer
    renderer = QSvgRenderer(QByteArray(payload))
    size = renderer.defaultSize()
    if not renderer.isValid() or not size.isValid() or size.width() * size.height() > 16_000_000:
        return QImage()
    size.scale(1000, 700, Qt.KeepAspectRatio)
    image = QImage(size, QImage.Format_ARGB32_Premultiplied)
    image.fill(Qt.transparent)
    painter = QPainter(image)
    renderer.render(painter)
    painter.end()
    return image
