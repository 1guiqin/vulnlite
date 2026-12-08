"""Hand-drawn vector icons so the app has no external icon dependency."""

from __future__ import annotations

import math
from functools import lru_cache

from PyQt5.QtCore import QPointF, QRectF, Qt
from PyQt5.QtGui import (
    QColor,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)
from PyQt5.QtWidgets import QApplication


def _color(value: str) -> QColor:
    return QColor(value)


@lru_cache(maxsize=256)
def icon(name: str, color: str = "#8ea3bd", size: int = 20) -> QIcon:
    dpr = 2
    pixmap = QPixmap(size * dpr, size * dpr)
    pixmap.fill(Qt.transparent)
    pixmap.setDevicePixelRatio(dpr)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing, True)
    # The pixmap has devicePixelRatio=2, so QPainter's logical canvas is `size`
    # pixels; scaling by 2x again would clip every icon at a quarter of its box.
    painter.scale(size / 24.0, size / 24.0)
    pen = QPen(_color(color), 1.7)
    pen.setCapStyle(Qt.RoundCap)
    pen.setJoinStyle(Qt.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.NoBrush)
    _draw(painter, name, _color(color))
    painter.end()
    return QIcon(pixmap)


def _draw(p: QPainter, name: str, color: QColor) -> None:
    accent = color
    if name == "shield":
        path = QPainterPath(QPointF(12, 2.6))
        path.lineTo(19.3, 5.7)
        path.lineTo(19.3, 11.2)
        path.cubicTo(19.3, 16.2, 16.3, 19.7, 12, 21.6)
        path.cubicTo(7.7, 19.7, 4.7, 16.2, 4.7, 11.2)
        path.lineTo(4.7, 5.7)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(8.3, 11.8), QPointF(11.0, 14.5))
        p.drawLine(QPointF(11.0, 14.5), QPointF(16.0, 9.1))
    elif name == "overview":
        p.drawRoundedRect(QRectF(3.2, 3.2, 7.2, 7.2), 1.6, 1.6)
        p.drawRoundedRect(QRectF(13.6, 3.2, 7.2, 7.2), 1.6, 1.6)
        p.drawRoundedRect(QRectF(3.2, 13.6, 7.2, 7.2), 1.6, 1.6)
        p.drawRoundedRect(QRectF(13.6, 13.6, 7.2, 7.2), 1.6, 1.6)
    elif name == "target":
        p.drawEllipse(QPointF(12, 12), 7.9, 7.9)
        p.drawEllipse(QPointF(12, 12), 3.6, 3.6)
        p.drawLine(QPointF(12, 1.6), QPointF(12, 5.0))
        p.drawLine(QPointF(12, 19.0), QPointF(12, 22.4))
        p.drawLine(QPointF(1.6, 12), QPointF(5.0, 12))
        p.drawLine(QPointF(19.0, 12), QPointF(22.4, 12))
        p.setBrush(accent)
        p.drawEllipse(QPointF(12, 12), 1.4, 1.4)
        p.setBrush(Qt.NoBrush)
    elif name == "scan":
        p.drawEllipse(QPointF(12, 12), 8.3, 8.3)
        p.drawEllipse(QPointF(12, 12), 4.4, 4.4)
        p.setBrush(accent)
        p.drawEllipse(QPointF(12, 12), 1.5, 1.5)
        p.setBrush(Qt.NoBrush)
        p.drawArc(QRectF(3.7, 3.7, 16.6, 16.6), 35 * 16, 55 * 16)
        p.drawLine(QPointF(12, 12), QPointF(18.0, 6.0))
    elif name == "results":
        p.drawLine(QPointF(3.4, 20.4), QPointF(21.0, 20.4))
        p.drawLine(QPointF(5.4, 17.2), QPointF(5.4, 12.5))
        p.drawLine(QPointF(10.0, 17.2), QPointF(10.0, 8.3))
        p.drawLine(QPointF(14.6, 17.2), QPointF(14.6, 13.6))
        p.drawLine(QPointF(19.2, 17.2), QPointF(19.2, 5.2))
        p.setBrush(accent)
        p.drawEllipse(QPointF(19.2, 3.5), 1.4, 1.4)
        p.setBrush(Qt.NoBrush)
    elif name == "report":
        path = QPainterPath(QPointF(5.0, 2.8))
        path.lineTo(14.2, 2.8)
        path.lineTo(19.0, 7.6)
        path.lineTo(19.0, 21.2)
        path.lineTo(5.0, 21.2)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(14.2, 2.8), QPointF(14.2, 7.6))
        p.drawLine(QPointF(14.2, 7.6), QPointF(19.0, 7.6))
        p.drawLine(QPointF(8.0, 11.8), QPointF(16.0, 11.8))
        p.drawLine(QPointF(8.0, 15.2), QPointF(16.0, 15.2))
        p.drawLine(QPointF(8.0, 18.6), QPointF(12.8, 18.6))
    elif name == "settings":
        p.drawEllipse(QPointF(12, 12), 3.2, 3.2)
        p.drawEllipse(QPointF(12, 12), 7.6, 7.6)
        for angle in range(0, 360, 45):
            rad = math.radians(angle)
            x1 = 12 + math.cos(rad) * 8.8
            y1 = 12 + math.sin(rad) * 8.8
            x2 = 12 + math.cos(rad) * 10.4
            y2 = 12 + math.sin(rad) * 10.4
            p.drawLine(QPointF(x1, y1), QPointF(x2, y2))
    elif name == "play":
        p.setBrush(accent)
        p.setPen(Qt.NoPen)
        path = QPainterPath(QPointF(7.5, 4.4))
        path.lineTo(19.2, 12.0)
        path.lineTo(7.5, 19.6)
        path.closeSubpath()
        p.drawPath(path)
    elif name == "stop":
        p.setBrush(accent)
        p.setPen(Qt.NoPen)
        p.drawRoundedRect(QRectF(6.0, 6.0, 12.0, 12.0), 2.0, 2.0)
    elif name == "plus":
        p.drawLine(QPointF(12, 4.4), QPointF(12, 19.6))
        p.drawLine(QPointF(4.4, 12), QPointF(19.6, 12))
    elif name == "trash":
        p.drawLine(QPointF(4.4, 6.2), QPointF(19.6, 6.2))
        p.drawLine(QPointF(9.0, 3.2), QPointF(15.0, 3.2))
        p.drawRoundedRect(QRectF(6.4, 6.2, 11.2, 14.4), 1.4, 1.4)
        p.drawLine(QPointF(10.0, 9.8), QPointF(10.0, 17.0))
        p.drawLine(QPointF(14.0, 9.8), QPointF(14.0, 17.0))
    elif name == "upload":
        p.drawLine(QPointF(12, 15.8), QPointF(12, 3.8))
        p.drawLine(QPointF(7.4, 8.3), QPointF(12, 3.8))
        p.drawLine(QPointF(16.6, 8.3), QPointF(12, 3.8))
        p.drawLine(QPointF(4.6, 14.6), QPointF(4.6, 19.6))
        p.drawLine(QPointF(4.6, 19.6), QPointF(19.4, 19.6))
        p.drawLine(QPointF(19.4, 19.6), QPointF(19.4, 14.6))
    elif name == "download":
        p.drawLine(QPointF(12, 3.8), QPointF(12, 15.6))
        p.drawLine(QPointF(7.4, 11.2), QPointF(12, 15.6))
        p.drawLine(QPointF(16.6, 11.2), QPointF(12, 15.6))
        p.drawLine(QPointF(4.6, 15.8), QPointF(4.6, 20.0))
        p.drawLine(QPointF(4.6, 20.0), QPointF(19.4, 20.0))
        p.drawLine(QPointF(19.4, 20.0), QPointF(19.4, 15.8))
    elif name == "folder":
        path = QPainterPath(QPointF(3.0, 6.0))
        path.lineTo(9.2, 6.0)
        path.lineTo(11.0, 8.2)
        path.lineTo(21.0, 8.2)
        path.lineTo(21.0, 19.5)
        path.lineTo(3.0, 19.5)
        path.closeSubpath()
        p.drawPath(path)
    elif name == "external":
        p.drawRoundedRect(QRectF(4.0, 7.0, 12.5, 13.0), 1.5, 1.5)
        p.drawLine(QPointF(12.5, 3.0), QPointF(21.0, 3.0))
        p.drawLine(QPointF(21.0, 3.0), QPointF(21.0, 11.5))
        p.drawLine(QPointF(21.0, 3.0), QPointF(11.5, 12.5))
    elif name == "search":
        p.drawEllipse(QPointF(10.6, 10.6), 6.2, 6.2)
        p.drawLine(QPointF(15.2, 15.2), QPointF(21.0, 21.0))
    elif name == "camera":
        p.drawRoundedRect(QRectF(3.0, 6.6, 18.0, 13.2), 2.0, 2.0)
        path = QPainterPath(QPointF(8.4, 6.6))
        path.lineTo(9.7, 4.2)
        path.lineTo(14.3, 4.2)
        path.lineTo(15.6, 6.6)
        p.drawPath(path)
        p.drawEllipse(QPointF(12, 13.2), 4.0, 4.0)
    elif name == "check":
        p.drawLine(QPointF(4.4, 12.2), QPointF(9.6, 17.4))
        p.drawLine(QPointF(9.6, 17.4), QPointF(19.6, 6.4))
    elif name == "refresh":
        p.drawArc(QRectF(3.4, 3.4, 17.2, 17.2), 40 * 16, 275 * 16)
        p.setBrush(accent)
        p.setPen(Qt.NoPen)
        path = QPainterPath(QPointF(18.1, 2.8))
        path.lineTo(20.2, 9.3)
        path.lineTo(13.8, 7.0)
        path.closeSubpath()
        p.drawPath(path)
    elif name == "lock":
        p.drawRoundedRect(QRectF(4.8, 10.0, 14.4, 11.0), 2.0, 2.0)
        p.drawArc(QRectF(7.4, 3.0, 9.2, 11.0), 0, 180 * 16)
        p.setBrush(accent)
        p.drawEllipse(QPointF(12, 15.0), 1.25, 1.25)
        p.setBrush(Qt.NoBrush)
        p.drawLine(QPointF(12, 16.1), QPointF(12, 18.3))
    elif name == "globe":
        p.drawEllipse(QPointF(12, 12), 8.8, 8.8)
        p.drawEllipse(QPointF(12, 12), 4.1, 8.8)
        p.drawLine(QPointF(3.4, 12), QPointF(20.6, 12))
        p.drawArc(QRectF(5.8, 6.2, 12.4, 11.6), 200 * 16, 140 * 16)
    elif name == "server":
        p.drawRoundedRect(QRectF(3.2, 3.6, 17.6, 6.4), 1.5, 1.5)
        p.drawRoundedRect(QRectF(3.2, 14.0, 17.6, 6.4), 1.5, 1.5)
        p.setBrush(accent)
        p.drawEllipse(QPointF(6.4, 6.8), 0.9, 0.9)
        p.drawEllipse(QPointF(6.4, 17.2), 0.9, 0.9)
        p.setBrush(Qt.NoBrush)
        p.drawLine(QPointF(10.0, 6.8), QPointF(17.6, 6.8))
        p.drawLine(QPointF(10.0, 17.2), QPointF(17.6, 17.2))
    elif name == "code":
        p.drawLine(QPointF(8.4, 5.8), QPointF(3.4, 12.0))
        p.drawLine(QPointF(3.4, 12.0), QPointF(8.4, 18.2))
        p.drawLine(QPointF(15.6, 5.8), QPointF(20.6, 12.0))
        p.drawLine(QPointF(20.6, 12.0), QPointF(15.6, 18.2))
        p.drawLine(QPointF(13.5, 4.4), QPointF(10.5, 19.6))
    elif name == "image":
        p.drawRoundedRect(QRectF(3.0, 4.0, 18.0, 16.0), 2.0, 2.0)
        p.drawEllipse(QPointF(8.2, 8.6), 1.7, 1.7)
        path = QPainterPath(QPointF(4.2, 17.6))
        path.lineTo(9.8, 12.0)
        path.lineTo(13.6, 15.8)
        path.lineTo(16.8, 12.6)
        path.lineTo(20.0, 15.8)
        p.drawPath(path)
    elif name == "clock":
        p.drawEllipse(QPointF(12, 12), 8.8, 8.8)
        p.drawLine(QPointF(12, 7.0), QPointF(12, 12.0))
        p.drawLine(QPointF(12, 12.0), QPointF(15.4, 14.4))
    elif name == "info":
        p.drawEllipse(QPointF(12, 12), 8.8, 8.8)
        p.setBrush(accent)
        p.drawEllipse(QPointF(12, 7.6), 1.0, 1.0)
        p.setBrush(Qt.NoBrush)
        p.drawLine(QPointF(12, 10.8), QPointF(12, 16.8))
    elif name == "zap":
        path = QPainterPath(QPointF(13.3, 2.6))
        path.lineTo(5.2, 13.4)
        path.lineTo(11.2, 13.4)
        path.lineTo(10.4, 21.4)
        path.lineTo(18.9, 10.1)
        path.lineTo(12.8, 10.1)
        path.closeSubpath()
        p.drawPath(path)
    elif name == "chevron":
        p.drawLine(QPointF(9.0, 5.0), QPointF(16.0, 12.0))
        p.drawLine(QPointF(16.0, 12.0), QPointF(9.0, 19.0))
    elif name == "arrow":
        p.drawLine(QPointF(3.6, 12.0), QPointF(20.0, 12.0))
        p.drawLine(QPointF(14.4, 6.4), QPointF(20.0, 12.0))
        p.drawLine(QPointF(20.0, 12.0), QPointF(14.4, 17.6))
    elif name == "alert":
        path = QPainterPath(QPointF(12, 3.0))
        path.lineTo(21.2, 20.2)
        path.lineTo(2.8, 20.2)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(12, 8.6), QPointF(12, 14.3))
        p.setBrush(accent)
        p.drawEllipse(QPointF(12, 17.2), 0.9, 0.9)
        p.setBrush(Qt.NoBrush)
    else:
        p.drawEllipse(QRectF(4, 4, 16, 16))


def logo_pixmap(size: int = 64) -> QPixmap:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing, True)
    painter.scale(size / 64.0, size / 64.0)
    gradient = QLinearGradient(4, 4, 60, 60)
    gradient.setColorAt(0.0, QColor("#153b3a"))
    gradient.setColorAt(1.0, QColor("#0b1b2e"))
    painter.setBrush(gradient)
    painter.setPen(QPen(QColor("#2b6559"), 1.5))
    painter.drawRoundedRect(QRectF(1.5, 1.5, 61, 61), 15, 15)
    painter.setPen(QPen(QColor("#62efc2"), 3.0, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    path = QPainterPath(QPointF(32, 13))
    path.lineTo(49, 20)
    path.lineTo(49, 34)
    path.cubicTo(49, 44, 42, 51, 32, 55)
    path.cubicTo(22, 51, 15, 44, 15, 34)
    path.lineTo(15, 20)
    path.closeSubpath()
    painter.drawPath(path)
    painter.drawLine(QPointF(23, 33), QPointF(30, 40))
    painter.drawLine(QPointF(30, 40), QPointF(43, 25))
    painter.end()
    return pixmap


def app_icon() -> QIcon:
    result = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256):
        result.addPixmap(logo_pixmap(size))
    return result


def logo_svg_like_label() -> QPixmap:
    return logo_pixmap(44)


def dot(color: str, size: int = 8) -> QPixmap:
    pixmap = QPixmap(size * 2, size * 2)
    pixmap.fill(Qt.transparent)
    pixmap.setDevicePixelRatio(2)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing, True)
    painter.setPen(Qt.NoPen)
    painter.setBrush(QColor(color))
    painter.drawEllipse(QRectF(0.5, 0.5, size - 1, size - 1))
    painter.end()
    return pixmap


def ensure_app() -> None:
    if QApplication.instance() is None:
        raise RuntimeError("QApplication must exist before creating icons")
