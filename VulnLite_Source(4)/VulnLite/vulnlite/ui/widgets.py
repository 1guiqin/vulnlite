"""Reusable PyQt widgets for the VulnLite interface."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable

from PyQt5.QtCore import (
    QEasingCurve,
    QPropertyAnimation,
    QSize,
    Qt,
    QTimer,
    pyqtSignal,
)
from PyQt5.QtGui import (
    QColor,
    QFont,
    QFontMetrics,
    QPainter,
    QPen,
    QPixmap,
    QTextCharFormat,
    QTextCursor,
)
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ..models import RISK_LABELS, RiskLevel
from .icons import dot, icon
from .theme import COLORS, RISK_COLORS


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def label(text: str = "", object_name: str = "", parent: QWidget | None = None) -> QLabel:
    item = QLabel(text, parent)
    if object_name:
        item.setObjectName(object_name)
    return item


def divider() -> QFrame:
    line = QFrame()
    line.setObjectName("Divider")
    line.setFrameShape(QFrame.NoFrame)
    return line


def clear_layout(layout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        child = item.layout()
        if widget is not None:
            widget.deleteLater()
        elif child is not None:
            clear_layout(child)


def make_search(placeholder: str) -> QLineEdit:
    edit = QLineEdit()
    edit.setPlaceholderText(placeholder)
    edit.addAction(icon("search", COLORS["faint"], 17), QLineEdit.LeadingPosition)
    edit.setClearButtonEnabled(True)
    return edit


def spacer() -> QWidget:
    item = QWidget()
    item.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
    return item


def configure_table(
    table: QTableWidget,
    headers: Iterable[str],
    *,
    stretch_last: bool = True,
) -> None:
    headers = list(headers)
    table.setColumnCount(len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.setShowGrid(False)
    table.setAlternatingRowColors(True)
    table.setSelectionBehavior(QAbstractItemView.SelectRows)
    table.setSelectionMode(QAbstractItemView.SingleSelection)
    table.setEditTriggers(QAbstractItemView.NoEditTriggers)
    table.setFocusPolicy(Qt.NoFocus)
    table.verticalHeader().setDefaultSectionSize(42)
    table.horizontalHeader().setHighlightSections(False)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
    if stretch_last:
        table.horizontalHeader().setStretchLastSection(True)
    table.setWordWrap(False)


def open_link_label() -> QLabel:
    item = QLabel()
    item.setOpenExternalLinks(True)
    item.setTextInteractionFlags(Qt.TextBrowserInteraction)
    return item


# ---------------------------------------------------------------------------
# Navigation and labels
# ---------------------------------------------------------------------------


class NavButton(QPushButton):
    def __init__(self, label_text: str, icon_name: str, parent: QWidget | None = None):
        super().__init__(label_text, parent)
        self.icon_name = icon_name
        self.setObjectName("NavButton")
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setIcon(icon(icon_name, COLORS["muted"], 18))
        self.setIconSize(QSize(18, 18))
        self.setMinimumHeight(40)
        self.set_active(False)

    def set_active(self, active: bool) -> None:
        self.setChecked(active)
        color = COLORS["accent"] if active else COLORS["muted"]
        self.setIcon(icon(self.icon_name, color, 18))


class RiskBadge(QLabel):
    def __init__(self, level: str = RiskLevel.INFO.value, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("RiskBadge")
        self.setAlignment(Qt.AlignCenter)
        self.setFixedHeight(22)
        self.setMinimumWidth(48)
        self.set_risk(level)

    def set_risk(self, level: str, text: str | None = None) -> None:
        level = level if level in RISK_LABELS else RiskLevel.INFO.value
        self.setProperty("risk", level)
        self.setText(text or RISK_LABELS.get(level, level))
        self.style().unpolish(self)
        self.style().polish(self)
        self.adjustSize()
        self.setFixedHeight(22)


class Pill(QLabel):
    def __init__(self, text: str = "", kind: str = "default", parent: QWidget | None = None):
        super().__init__(text, parent)
        self.setObjectName(
            {"accent": "PillAccent", "warn": "PillWarn"}.get(kind, "Pill")
        )
        self.setAlignment(Qt.AlignCenter)
        self.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Fixed)


class SectionHeader(QWidget):
    def __init__(
        self,
        title: str,
        subtitle: str = "",
        right: QWidget | None = None,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        text_layout = QVBoxLayout()
        text_layout.setContentsMargins(0, 0, 0, 0)
        text_layout.setSpacing(3)
        title_label = label(title, "SectionTitle")
        text_layout.addWidget(title_label)
        if subtitle:
            text_layout.addWidget(label(subtitle, "SectionSub"))
        layout.addLayout(text_layout)
        layout.addStretch(1)
        if right is not None:
            layout.addWidget(right)


class StatCard(QFrame):
    def __init__(
        self,
        title: str,
        icon_name: str,
        accent: str = COLORS["accent"],
        hint: str = "",
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setMinimumHeight(112)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(18, 16, 18, 14)
        outer.setSpacing(10)
        top = QHBoxLayout()
        top.setSpacing(10)
        tile = QFrame()
        tile.setFixedSize(36, 36)
        rgb = QColor(accent)
        tile.setStyleSheet(
            f"QFrame {{ background: rgba({rgb.red()},{rgb.green()},{rgb.blue()},28);"
            f" border: 1px solid rgba({rgb.red()},{rgb.green()},{rgb.blue()},72);"
            f" border-radius: 9px; }}"
        )
        tile_layout = QVBoxLayout(tile)
        tile_layout.setContentsMargins(0, 0, 0, 0)
        glyph = QLabel()
        glyph.setAlignment(Qt.AlignCenter)
        glyph.setPixmap(icon(icon_name, accent, 18).pixmap(18, 18))
        tile_layout.addWidget(glyph)
        top.addWidget(tile)
        top.addWidget(label(title, "StatLabel"), 0, Qt.AlignVCenter)
        top.addStretch(1)
        outer.addLayout(top)
        row = QHBoxLayout()
        row.setSpacing(6)
        self.value_label = label("0", "Value")
        row.addWidget(self.value_label)
        self.unit_label = label("", "Muted")
        self.unit_label.setAlignment(Qt.AlignBottom)
        self.unit_label.setContentsMargins(0, 0, 0, 6)
        row.addWidget(self.unit_label)
        row.addStretch(1)
        outer.addLayout(row)
        self.hint_label = label(hint, "StatHint")
        outer.addWidget(self.hint_label)

    def set_value(self, value: str | int, hint: str | None = None, unit: str = "") -> None:
        self.value_label.setText(str(value))
        self.unit_label.setText(unit)
        if hint is not None:
            self.hint_label.setText(hint)


class MetaChip(QWidget):
    def __init__(self, key: str, value: str, color: str = COLORS["muted"], parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(5)
        key_label = label(f"{key}", "TinyMuted")
        value_label = QLabel(value)
        value_label.setStyleSheet(f"color:{color};font-size:10px;font-weight:600;")
        layout.addWidget(key_label)
        layout.addWidget(value_label)


# ---------------------------------------------------------------------------
# Page scaffolding
# ---------------------------------------------------------------------------


class ScrollPage(QWidget):
    def __init__(self, parent: QWidget | None = None, *, margins: tuple[int, int, int, int] = (28, 22, 28, 28)):
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        self.scroll.setObjectName("PageScroll")
        self.content = QWidget()
        self.content.setObjectName("Page")
        self.body = QVBoxLayout(self.content)
        self.body.setContentsMargins(*margins)
        self.body.setSpacing(18)
        self.scroll.setWidget(self.content)
        outer.addWidget(self.scroll)


class Card(QFrame):
    def __init__(self, parent: QWidget | None = None, *, soft: bool = False):
        super().__init__(parent)
        self.setObjectName("CardSoft" if soft else "Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(20, 18, 20, 18)
        self.body.setSpacing(14)


class EmptyState(QWidget):
    def __init__(
        self,
        title: str,
        text: str,
        *,
        icon_name: str = "search",
        action_text: str = "",
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 44, 20, 44)
        layout.setSpacing(10)
        layout.setAlignment(Qt.AlignCenter)
        tile = QLabel()
        tile.setAlignment(Qt.AlignCenter)
        tile.setPixmap(icon(icon_name, COLORS["faint"], 34).pixmap(34, 34))
        layout.addWidget(tile, 0, Qt.AlignCenter)
        title_label = label(title, "SectionTitle")
        title_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(title_label)
        text_label = label(text, "Muted")
        text_label.setAlignment(Qt.AlignCenter)
        text_label.setWordWrap(True)
        layout.addWidget(text_label)
        self.action_button: QPushButton | None = None
        if action_text:
            self.action_button = QPushButton(action_text)
            self.action_button.setObjectName("Ghost")
            self.action_button.setCursor(Qt.PointingHandCursor)
            layout.addWidget(self.action_button, 0, Qt.AlignCenter)


# ---------------------------------------------------------------------------
# Visualization
# ---------------------------------------------------------------------------


class RiskGauge(QWidget):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setMinimumSize(206, 196)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.score = 0.0
        self.level = RiskLevel.INFO.value
        self.has_data = False

    def set_score(self, score: float, level: str, has_data: bool = True) -> None:
        self.score = max(0.0, min(1.0, float(score)))
        self.level = level
        self.has_data = has_data
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        margin = 26
        size = min(self.width() - margin * 2, self.height() - 24)
        rect = self.rect()
        arc_rect = rect.adjusted(
            (rect.width() - size) // 2,
            12,
            -(rect.width() - size) // 2,
            -(rect.height() - size) + 4,
        )
        pen = QPen(QColor("#1a2d43"), 11, Qt.SolidLine, Qt.RoundCap)
        painter.setPen(pen)
        painter.drawArc(arc_rect, 210 * 16, -240 * 16)
        if self.has_data:
            color = QColor(RISK_COLORS.get(self.level, COLORS["info"]))
            pen = QPen(color, 11, Qt.SolidLine, Qt.RoundCap)
            painter.setPen(pen)
            painter.drawArc(arc_rect, 210 * 16, int(-240 * 16 * self.score))
        # Tick marks
        painter.setPen(QPen(QColor("#2c4058"), 1.2))
        center = arc_rect.center()
        radius = arc_rect.width() / 2
        import math

        for step in range(9):
            angle = math.radians(210 - 30 * step)
            x1 = center.x() + math.cos(angle) * (radius - 18)
            y1 = center.y() - math.sin(angle) * (radius - 18)
            x2 = center.x() + math.cos(angle) * (radius - 12)
            y2 = center.y() - math.sin(angle) * (radius - 12)
            painter.drawLine(int(x1), int(y1), int(x2), int(y2))
        # Center text
        painter.setPen(QColor(COLORS["text"]))
        font = QFont("Microsoft YaHei UI", 28)
        font.setBold(True)
        painter.setFont(font)
        value = f"{self.score * 100:.0f}" if self.has_data else "--"
        painter.drawText(
            self.rect().adjusted(0, 38, 0, 0),
            Qt.AlignHCenter | Qt.AlignTop,
            value,
        )
        painter.setPen(QColor(COLORS["muted"]))
        painter.setFont(QFont("Microsoft YaHei UI", 8))
        painter.drawText(
            self.rect().adjusted(0, 86, 0, 0),
            Qt.AlignHCenter | Qt.AlignTop,
            "RISK SCORE / 100",
        )
        if self.has_data:
            color = QColor(RISK_COLORS.get(self.level, COLORS["info"]))
            painter.setBrush(color)
            painter.setPen(Qt.NoPen)
            label_text = RISK_LABELS.get(self.level, self.level)
            width = 58
            painter.drawRoundedRect(
                self.rect().center().x() - width // 2,
                self.height() - 46,
                width,
                22,
                11,
                11,
            )
            painter.setPen(QColor("#0a1420"))
            painter.setFont(QFont("Microsoft YaHei UI", 9, QFont.Bold))
            painter.drawText(
                self.rect().center().x() - width // 2,
                self.height() - 46,
                width,
                22,
                Qt.AlignCenter,
                label_text,
            )
        else:
            painter.setPen(QColor(COLORS["faint"]))
            painter.setFont(QFont("Microsoft YaHei UI", 9))
            painter.drawText(
                self.rect().adjusted(0, self.height() - 48, 0, 0),
                Qt.AlignHCenter | Qt.AlignTop,
                "等待首轮扫描",
            )
        painter.end()


class StageList(QWidget):
    STATUS_TEXT = {
        "pending": "等待",
        "running": "进行中",
        "done": "完成",
        "skipped": "跳过",
        "error": "异常",
    }

    def __init__(self, stages: list[tuple[str, str]], parent: QWidget | None = None):
        super().__init__(parent)
        self.rows: dict[str, dict] = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)
        for key, stage_label in stages:
            row = QWidget()
            row.setObjectName("StageRow")
            row.setProperty("status", "pending")
            row.setFixedHeight(26)
            row_layout = QHBoxLayout(row)
            row_layout.setContentsMargins(7, 2, 7, 2)
            row_layout.setSpacing(9)
            dot_label = QLabel()
            dot_label.setObjectName("StageDot")
            dot_label.setProperty("status", "pending")
            dot_label.setFixedSize(8, 8)
            name = label(stage_label, "StageName")
            status = label("等待", "StageStatus")
            status.setProperty("status", "pending")
            status.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
            status.setMinimumWidth(108)
            row_layout.addWidget(dot_label)
            row_layout.addWidget(name)
            row_layout.addStretch(1)
            row_layout.addWidget(status)
            self.rows[key] = {
                "row": row,
                "dot": dot_label,
                "name": name,
                "status": status,
            }
            layout.addWidget(row)
        self.setMinimumHeight(len(stages) * 26 + max(0, len(stages) - 1) * 3)

    def reset(self) -> None:
        for key in self.rows:
            self.set_stage(key, "pending", "等待")

    def set_stage(self, key: str, status: str, message: str = "") -> None:
        if key not in self.rows:
            return
        entry = self.rows[key]
        status = status if status in self.STATUS_TEXT else "pending"
        text = self.STATUS_TEXT[status]
        if message and status in ("done", "running", "skipped", "error"):
            text = f"{text} · {message}"
        metrics = QFontMetrics(entry["status"].font())
        entry["status"].setText(metrics.elidedText(text, Qt.ElideRight, 210))
        entry["status"].setToolTip(message)
        entry["status"].setProperty("status", status)
        entry["dot"].setProperty("status", status)
        entry["row"].setProperty("status", status)
        for widget in (entry["status"], entry["dot"], entry["row"]):
            widget.style().unpolish(widget)
            widget.style().polish(widget)
        if status == "running":
            entry["name"].setStyleSheet(f"color:{COLORS['text']};font-size:11px;font-weight:600;")
        else:
            entry["name"].setStyleSheet("")


class LogConsole(QTextEdit):
    LEVEL_COLORS = {
        "info": "#8ba2bb",
        "success": "#5ce2b8",
        "warn": "#f4c267",
        "error": "#ff8494",
        "system": "#78a9e8",
    }

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("LogConsole")
        self.setReadOnly(True)
        self.setAcceptRichText(False)
        self.document().setMaximumBlockCount(1200)
        self.setMinimumHeight(128)
        self.setFont(QFont("Cascadia Mono", 9))
        self.setPlaceholderText("扫描日志将在这里实时输出…")

    def append_line(self, message: str, level: str = "info", target: str = "") -> None:
        cursor = self.textCursor()
        cursor.movePosition(QTextCursor.End)
        stamp = datetime.now().strftime("%H:%M:%S")
        fmt = QTextCharFormat()
        fmt.setForeground(QColor("#4d657e"))
        cursor.insertText(f"[{stamp}] ", fmt)
        if target:
            fmt.setForeground(QColor("#5f88ae"))
            host = target.replace("http://", "").replace("https://", "").rstrip("/")
            cursor.insertText(f"{host[:24]} ", fmt)
        fmt.setForeground(QColor(self.LEVEL_COLORS.get(level, "#8ba2bb")))
        cursor.insertText(message + "\n", fmt)
        self.setTextCursor(cursor)
        self.ensureCursorVisible()


class Toast(QFrame):
    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setObjectName("Toast")
        self.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self.setFixedHeight(46)
        self.setMinimumWidth(280)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 0, 18, 0)
        layout.setSpacing(9)
        self.icon_label = QLabel()
        layout.addWidget(self.icon_label)
        self.text_label = QLabel()
        self.text_label.setObjectName("ToastText")
        layout.addWidget(self.text_label, 1)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._fade_out)
        self._animation: QPropertyAnimation | None = None
        self.hide()

    def show_message(self, text: str, kind: str = "info", duration: int = 3200) -> None:
        colors = {
            "success": (COLORS["accent"], "check"),
            "warning": (COLORS["medium"], "alert"),
            "error": (COLORS["high"], "alert"),
            "info": (COLORS["blue"], "info"),
        }
        color, icon_name = colors.get(kind, colors["info"])
        self.setStyleSheet(
            f"QFrame#Toast {{ background:#0f2536; border:1px solid {color}66;"
            f" border-radius:10px; }}"
        )
        self.icon_label.setPixmap(icon(icon_name, color, 17).pixmap(17, 17))
        self.text_label.setText(text)
        self.adjustSize()
        self.setFixedHeight(46)
        self.setMinimumWidth(280)
        if self.parentWidget():
            self.move(
                self.parentWidget().width() - self.width() - 30,
                self.parentWidget().height() - self.height() - 46,
            )
        self.show()
        self.raise_()
        if self._animation:
            self._animation.stop()
        effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(effect)
        animation = QPropertyAnimation(effect, b"opacity", self)
        animation.setDuration(180)
        animation.setStartValue(0.0)
        animation.setEndValue(1.0)
        animation.setEasingCurve(QEasingCurve.OutCubic)
        animation.start()
        self._animation = animation
        self._timer.start(duration)

    def _fade_out(self) -> None:
        effect = self.graphicsEffect()
        if effect is None:
            self.hide()
            return
        animation = QPropertyAnimation(effect, b"opacity", self)
        animation.setDuration(220)
        animation.setStartValue(1.0)
        animation.setEndValue(0.0)
        animation.setEasingCurve(QEasingCurve.InCubic)
        animation.finished.connect(self.hide)
        animation.start()
        self._animation = animation

    def reposition(self) -> None:
        if self.parentWidget() and self.isVisible():
            self.move(
                self.parentWidget().width() - self.width() - 30,
                self.parentWidget().height() - self.height() - 46,
            )


class RiskDistribution(QWidget):
    """Three compact rows showing high / medium / low counts."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(9)
        self.values: dict[str, QLabel] = {}
        for level in ("high", "medium", "low"):
            row = QHBoxLayout()
            row.setSpacing(8)
            dot_label = QLabel()
            dot_label.setPixmap(dot(RISK_COLORS[level], 7))
            row.addWidget(dot_label)
            row.addWidget(label(RISK_LABELS[level], "Muted"))
            row.addStretch(1)
            value = QLabel("0")
            value.setStyleSheet(
                f"color:{RISK_COLORS[level]};font-size:13px;font-weight:700;"
            )
            row.addWidget(value)
            self.values[level] = value
            layout.addLayout(row)

    def set_counts(self, high: int, medium: int, low: int) -> None:
        for key, value in (("high", high), ("medium", medium), ("low", low)):
            self.values[key].setText(str(value))


class HorizontalMetricBar(QWidget):
    """Thin segmented bar used in the overview risk panel."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFixedHeight(8)
        self.high = self.medium = self.low = 0

    def set_counts(self, high: int, medium: int, low: int) -> None:
        self.high, self.medium, self.low = high, medium, low
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        total = max(1, self.high + self.medium + self.low)
        width = self.width()
        x = 0.0
        for count, color in (
            (self.high, COLORS["high"]),
            (self.medium, COLORS["medium"]),
            (self.low, COLORS["low"]),
        ):
            if count <= 0:
                continue
            segment = width * count / total
            painter.setBrush(QColor(color))
            painter.setPen(Qt.NoPen)
            painter.drawRoundedRect(int(x), 0, max(3, int(segment)), self.height(), 4, 4)
            x += segment
        if total <= 1 and self.high + self.medium + self.low == 0:
            painter.setBrush(QColor("#1b2d43"))
            painter.drawRoundedRect(0, 0, width, self.height(), 4, 4)
        painter.end()
