"""Overview dashboard: posture, pipeline, recent findings and history."""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any

from PyQt5.QtCore import QPointF, QRectF, Qt, pyqtSignal
from PyQt5.QtGui import QColor, QFont, QPainter, QPen, QPolygonF
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ...models import RISK_LABELS, RiskLevel, ScanBundle, Target
from ..icons import icon
from ..theme import COLORS, RISK_COLORS
from ..widgets import (
    Card,
    EmptyState,
    HorizontalMetricBar,
    Pill,
    RiskBadge,
    RiskDistribution,
    RiskGauge,
    ScrollPage,
    SectionHeader,
    StatCard,
    configure_table,
    label,
)


class HeroRadar(QWidget):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFixedSize(226, 186)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        center = QPointF(self.width() * 0.52, self.height() * 0.52)
        max_radius = min(self.width(), self.height()) * 0.42
        for index, alpha in enumerate((70, 48, 30)):
            radius = max_radius * (0.42 + index * 0.28)
            pen = QPen(QColor(66, 217, 164, alpha), 0.9)
            pen.setStyle(Qt.DashLine if index == 2 else Qt.SolidLine)
            painter.setPen(pen)
            painter.drawEllipse(center, radius, radius)
        # Crosshair
        painter.setPen(QPen(QColor(88, 170, 157, 35), 1))
        painter.drawLine(
            int(center.x() - max_radius), int(center.y()),
            int(center.x() + max_radius), int(center.y()),
        )
        painter.drawLine(
            int(center.x()), int(center.y() - max_radius),
            int(center.x()), int(center.y() + max_radius),
        )
        # Sweep wedge
        wedge = QPolygonF(
            [
                center,
                QPointF(center.x() + max_radius * math.cos(math.radians(-32)),
                        center.y() + max_radius * math.sin(math.radians(-32))),
                QPointF(center.x() + max_radius * math.cos(math.radians(-68)),
                        center.y() + max_radius * math.sin(math.radians(-68))),
            ]
        )
        painter.setBrush(QColor(66, 217, 164, 26))
        painter.setPen(Qt.NoPen)
        painter.drawPolygon(wedge)
        # Sweep line
        painter.setPen(QPen(QColor(99, 239, 195, 140), 1.4))
        painter.drawLine(
            center,
            QPointF(
                center.x() + max_radius * math.cos(math.radians(-32)),
                center.y() + max_radius * math.sin(math.radians(-32)),
            ),
        )
        # Dots
        for angle, radius, color, size in (
            (-38, 0.72, COLORS["accent"], 4.0),
            (50, 0.53, COLORS["blue"], 3.0),
            (151, 0.82, COLORS["medium"], 3.2),
            (205, 0.35, COLORS["accent"], 2.4),
        ):
            point = QPointF(
                center.x() + max_radius * radius * math.cos(math.radians(angle)),
                center.y() + max_radius * radius * math.sin(math.radians(angle)),
            )
            painter.setBrush(QColor(color))
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(point, size, size)
        painter.setBrush(QColor(66, 217, 164, 200))
        painter.drawEllipse(center, 3.0, 3.0)
        painter.setPen(QColor(97, 129, 151, 150))
        painter.setFont(QFont("Cascadia Mono", 7))
        painter.drawText(QRectF(0, self.height() - 19, self.width() - 10, 14),
                         Qt.AlignRight, "LOCAL / PASSIVE")
        painter.end()


class PipelineStep(QFrame):
    def __init__(self, index: int, title: str, subtitle: str, color: str, parent=None):
        super().__init__(parent)
        self.setObjectName("Inset")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 11, 12, 10)
        layout.setSpacing(5)
        top = QHBoxLayout()
        top.setSpacing(8)
        number = QLabel(f"{index:02d}")
        number.setStyleSheet(
            f"color:{color};font-family:'Cascadia Mono';font-size:10px;font-weight:700;"
        )
        top.addWidget(number)
        top.addStretch(1)
        dot = QLabel()
        dot.setFixedSize(6, 6)
        dot.setStyleSheet(f"background:{color};border-radius:3px;")
        top.addWidget(dot)
        layout.addLayout(top)
        title_label = QLabel(title)
        title_label.setStyleSheet("color:#dbe8f7;font-size:12px;font-weight:600;")
        layout.addWidget(title_label)
        sub = QLabel(subtitle)
        sub.setStyleSheet("color:#5e7692;font-size:9px;")
        sub.setWordWrap(True)
        layout.addWidget(sub)


class OverviewPage(ScrollPage):
    scan_requested = pyqtSignal()
    targets_requested = pyqtSignal()
    results_requested = pyqtSignal()
    history_requested = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("OverviewPage")
        self._build_hero()
        self._build_stats()
        self._build_posture()
        self._build_recent()
        self.body.addStretch(1)

    # ------------------------------------------------------------------
    def _build_hero(self) -> None:
        hero = QFrame()
        hero.setObjectName("Hero")
        hero.setMinimumHeight(206)
        layout = QHBoxLayout(hero)
        layout.setContentsMargins(30, 24, 24, 24)
        layout.setSpacing(10)
        left = QVBoxLayout()
        left.setSpacing(9)
        eyebrow = label("AUTOMATED SECURITY ASSESSMENT", "HeroEyebrow")
        left.addWidget(eyebrow)
        title = label("让每一次扫描，都变成可执行的修复清单。", "HeroTitle")
        title.setWordWrap(True)
        left.addWidget(title)
        text = label(
            "端口、爬虫、目录、注入、截图与风险模型在一个本地流水线中自动完成。"
            "只发送必要的只读请求，数据不离开你的电脑。",
            "HeroText",
        )
        text.setWordWrap(True)
        text.setMaximumWidth(740)
        left.addWidget(text)
        actions = QHBoxLayout()
        actions.setSpacing(10)
        scan_btn = QPushButton("启动自动扫描")
        scan_btn.setObjectName("Primary")
        scan_btn.setIcon(icon("play", "#04241b", 15))
        scan_btn.setCursor(Qt.PointingHandCursor)
        scan_btn.clicked.connect(self.scan_requested.emit)
        target_btn = QPushButton("管理扫描目标")
        target_btn.setObjectName("Ghost")
        target_btn.setIcon(icon("target", COLORS["text_soft"], 15))
        target_btn.setCursor(Qt.PointingHandCursor)
        target_btn.clicked.connect(self.targets_requested.emit)
        actions.addWidget(scan_btn)
        actions.addWidget(target_btn)
        actions.addSpacing(8)
        actions.addWidget(Pill("授权模式 · 只读检测", "accent"))
        actions.addStretch(1)
        left.addLayout(actions)
        layout.addLayout(left, 1)
        layout.addWidget(HeroRadar(), 0, Qt.AlignRight | Qt.AlignVCenter)
        self.body.addWidget(hero)

    def _build_stats(self) -> None:
        row = QHBoxLayout()
        row.setSpacing(14)
        self.stat_targets = StatCard("扫描目标", "target", COLORS["blue"], "授权范围内的资产")
        self.stat_ports = StatCard("开放端口", "server", COLORS["accent"], "最近一次扫描")
        self.stat_findings = StatCard("风险发现", "results", COLORS["purple"], "规则 + 图像 + ML")
        self.stat_high = StatCard("高危项", "alert", COLORS["high"], "需要优先处置")
        for card in (self.stat_targets, self.stat_ports, self.stat_findings, self.stat_high):
            row.addWidget(card, 1)
        self.body.addLayout(row)

    def _build_posture(self) -> None:
        row = QHBoxLayout()
        row.setSpacing(14)
        risk_card = Card()
        risk_card.setMinimumHeight(310)
        header = QHBoxLayout()
        header.addWidget(label("风险态势", "SectionTitle"))
        header.addStretch(1)
        header.addWidget(Pill("ML PRIORITIZED", "accent"))
        risk_card.body.addLayout(header)
        risk_body = QHBoxLayout()
        risk_body.setSpacing(18)
        self.gauge = RiskGauge()
        self.gauge.setFixedWidth(230)
        risk_body.addWidget(self.gauge)
        side = QVBoxLayout()
        side.setSpacing(8)
        side.addSpacing(4)
        self.risk_level_label = QLabel("等待扫描")
        self.risk_level_label.setStyleSheet(
            "color:#dbe8f7;font-size:20px;font-weight:700;"
        )
        side.addWidget(self.risk_level_label)
        self.risk_note = label("完成首轮扫描后，模型将自动标记高 / 中 / 低风险。", "Muted")
        self.risk_note.setWordWrap(True)
        self.risk_note.setMinimumWidth(160)
        side.addWidget(self.risk_note)
        side.addSpacing(5)
        self.metric_bar = HorizontalMetricBar()
        side.addWidget(self.metric_bar)
        self.distribution = RiskDistribution()
        side.addWidget(self.distribution)
        side.addStretch(1)
        self.model_note = label("RiskNet v1 · 本地逻辑回归", "TinyMuted")
        side.addWidget(self.model_note)
        risk_body.addLayout(side, 1)
        risk_card.body.addLayout(risk_body)
        row.addWidget(risk_card, 5)

        pipeline_card = Card()
        pipeline_card.setMinimumHeight(310)
        p_header = QHBoxLayout()
        p_header.addWidget(label("自动编排流水线", "SectionTitle"))
        p_header.addStretch(1)
        p_header.addWidget(Pill("7 STAGES"))
        pipeline_card.body.addLayout(p_header)
        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.setVerticalSpacing(8)
        steps = [
            ("端口探测", "开放端口与服务指纹", COLORS["blue"]),
            ("网页爬虫", "同源页面 / 表单 / 参数", COLORS["accent"]),
            ("目录爆破", "常见路径与状态码", COLORS["purple"]),
            ("SQL 注入", "报错与布尔特征", COLORS["high"]),
            ("XSS", "反射型回显验证", COLORS["medium"]),
            ("截图取证", "浏览器 + 图像识别", "#5fd6c0"),
            ("风险分级", "本地 ML 优先级", "#a8b7ff"),
        ]
        for index, (title, sub, color) in enumerate(steps, start=1):
            grid.addWidget(
                PipelineStep(index, title, sub, color),
                (index - 1) // 4,
                (index - 1) % 4,
            )
        pipeline_card.body.addLayout(grid)
        footer = QHBoxLayout()
        footer.setSpacing(7)
        for text in ("本地执行", "只读 Payload", "请求预算", "范围校验"):
            footer.addWidget(Pill(text))
        footer.addStretch(1)
        pipeline_card.body.addLayout(footer)
        row.addWidget(pipeline_card, 7)
        self.body.addLayout(row)

    def _build_recent(self) -> None:
        row = QHBoxLayout()
        row.setSpacing(14)
        findings_card = Card()
        header = QHBoxLayout()
        header.addWidget(label("最近发现", "SectionTitle"))
        header.addStretch(1)
        view_all = QPushButton("查看全部")
        view_all.setObjectName("LinkButton")
        view_all.setCursor(Qt.PointingHandCursor)
        view_all.setIcon(icon("arrow", COLORS["accent"], 14))
        view_all.clicked.connect(self.results_requested.emit)
        header.addWidget(view_all)
        findings_card.body.addLayout(header)
        self.findings_stack = QStackedWidget()
        self.findings_table = QTableWidget()
        configure_table(
            self.findings_table, ["风险", "类型", "标题", "目标", "评分"]
        )
        self.findings_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.findings_table.setColumnWidth(0, 66)
        self.findings_table.setColumnWidth(1, 86)
        self.findings_table.setColumnWidth(3, 190)
        self.findings_table.setColumnWidth(4, 60)
        self.findings_table.setMinimumHeight(246)
        self.findings_table.cellDoubleClicked.connect(lambda *_: self.results_requested.emit())
        empty = EmptyState(
            "还没有扫描结果",
            "添加授权目标并运行一次自动扫描，风险发现会显示在这里。",
            icon_name="scan",
            action_text="去添加目标",
        )
        if empty.action_button:
            empty.action_button.clicked.connect(self.targets_requested.emit)
        self.findings_stack.addWidget(self.findings_table)
        self.findings_stack.addWidget(empty)
        findings_card.body.addWidget(self.findings_stack)
        row.addWidget(findings_card, 7)

        history_card = Card()
        h_header = QHBoxLayout()
        h_header.addWidget(label("最近扫描", "SectionTitle"))
        h_header.addStretch(1)
        self.history_count = Pill("0 RUNS")
        h_header.addWidget(self.history_count)
        history_card.body.addLayout(h_header)
        self.history_stack = QStackedWidget()
        self.history_table = QTableWidget()
        configure_table(self.history_table, ["时间", "目标", "风险", "发现"])
        self.history_table.setColumnWidth(0, 84)
        self.history_table.setColumnWidth(1, 92)
        self.history_table.setColumnWidth(2, 64)
        self.history_table.setColumnWidth(3, 50)
        self.history_table.setMaximumHeight(246)
        self.history_table.setMinimumHeight(246)
        self.history_table.cellDoubleClicked.connect(self._history_open)
        h_empty = EmptyState(
            "暂无历史",
            "完成扫描后，报告历史会自动保存在本地。",
            icon_name="clock",
        )
        self.history_stack.addWidget(self.history_table)
        self.history_stack.addWidget(h_empty)
        history_card.body.addWidget(self.history_stack)
        row.addWidget(history_card, 4)
        self.body.addLayout(row)

        note = QFrame()
        note.setObjectName("CardSoft")
        note_layout = QHBoxLayout(note)
        note_layout.setContentsMargins(16, 11, 16, 11)
        note_layout.setSpacing(9)
        icon_label = QLabel()
        icon_label.setPixmap(icon("lock", COLORS["medium"], 16).pixmap(16, 16))
        note_layout.addWidget(icon_label)
        note_text = label(
            "仅扫描你拥有或已获得明确授权的资产。VulnLite 不会扫描子域、相邻 IP，"
            "也不会发送修改数据的请求。",
            "TinyMuted",
        )
        note_text.setWordWrap(True)
        note_layout.addWidget(note_text, 1)
        self.body.addWidget(note)

    # ------------------------------------------------------------------
    def update_data(
        self,
        bundle: ScanBundle | None,
        targets: list[Target],
        history: list[dict[str, Any]],
    ) -> None:
        target_count = len(targets)
        if bundle and bundle.results:
            open_ports = sum(result.open_ports for result in bundle.results)
            findings = bundle.total_findings
            high = bundle.high_count
            medium = bundle.medium_count
            low = bundle.low_count
            self.stat_targets.set_value(len(bundle.results), f"已扫描 · 共 {target_count} 个目标")
            self.stat_ports.set_value(open_ports, "TCP Connect 探测")
            self.stat_findings.set_value(findings, "跨全部目标聚合")
            self.stat_high.set_value(high, "优先修复高危项")
            self.gauge.set_score(bundle.risk_score, bundle.risk_level, True)
            self.risk_level_label.setText(
                f"{RISK_LABELS.get(bundle.risk_level, bundle.risk_level)}风险"
            )
            color = RISK_COLORS.get(bundle.risk_level, COLORS["info"])
            self.risk_level_label.setStyleSheet(
                f"color:{color};font-size:20px;font-weight:700;"
            )
            self.risk_note.setText(
                f"发现 {findings} 项风险，其中 {high} 项高危、{medium} 项中危、"
                f"{low} 项低危。修复建议已写入报告。"
            )
            self.metric_bar.set_counts(high, medium, low)
            self.distribution.set_counts(high, medium, low)
            accuracy = bundle.model_info.get("train_accuracy", "—")
            self.model_note.setText(
                f"RiskNet v1 · 训练准确率 {accuracy} · {bundle.finished_at[11:16]} 更新"
                if isinstance(accuracy, (int, float))
                else "RiskNet v1 · 本地逻辑回归"
            )
            self._fill_findings(bundle)
        else:
            self.stat_targets.set_value(target_count, "等待首次扫描")
            self.stat_ports.set_value("—", "尚未执行")
            self.stat_findings.set_value("—", "规则 + 图像 + ML")
            self.stat_high.set_value("—", "优先修复高危项")
            self.gauge.set_score(0, RiskLevel.INFO.value, False)
            self.risk_level_label.setText("等待扫描")
            self.risk_level_label.setStyleSheet(
                "color:#dbe8f7;font-size:20px;font-weight:700;"
            )
            self.risk_note.setText("完成首轮扫描后，模型将自动标记高 / 中 / 低风险。")
            self.metric_bar.set_counts(0, 0, 0)
            self.distribution.set_counts(0, 0, 0)
            self.findings_stack.setCurrentIndex(1)
        self._fill_history(history)

    def _fill_findings(self, bundle: ScanBundle) -> None:
        findings = sorted(
            [f for result in bundle.results for f in result.findings],
            key=lambda item: item.risk_score,
            reverse=True,
        )[:7]
        if not findings:
            self.findings_stack.setCurrentIndex(1)
            return
        self.findings_stack.setCurrentIndex(0)
        self.findings_table.setRowCount(len(findings))
        for row, finding in enumerate(findings):
            badge = RiskBadge(finding.risk_level)
            holder = QWidget()
            holder_layout = QHBoxLayout(holder)
            holder_layout.setContentsMargins(6, 3, 4, 3)
            holder_layout.addWidget(badge)
            holder_layout.addStretch(1)
            self.findings_table.setCellWidget(row, 0, holder)
            category = QTableWidgetItem(finding.category_label)
            category.setForeground(QColor(COLORS["muted"]))
            self.findings_table.setItem(row, 1, category)
            title = QTableWidgetItem(finding.title)
            title.setForeground(QColor(COLORS["text_soft"]))
            self.findings_table.setItem(row, 2, title)
            target = QTableWidgetItem(finding.target_url.replace("https://", "").replace("http://", ""))
            target.setForeground(QColor(COLORS["faint"]))
            self.findings_table.setItem(row, 3, target)
            score = QTableWidgetItem(f"{finding.risk_score * 100:.0f}")
            score.setForeground(QColor(RISK_COLORS.get(finding.risk_level, COLORS["muted"])))
            score.setTextAlignment(Qt.AlignCenter)
            self.findings_table.setItem(row, 4, score)

    def _fill_history(self, history: list[dict[str, Any]]) -> None:
        self.history_count.setText(f"{len(history)} RUNS")
        if not history:
            self.history_stack.setCurrentIndex(1)
            return
        entries = history[:5]
        self.history_stack.setCurrentIndex(0)
        self.history_table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            stamp = str(entry.get("finished_at") or entry.get("started_at") or "")
            try:
                display = datetime.fromisoformat(stamp).strftime("%m-%d %H:%M")
            except ValueError:
                display = stamp[5:16].replace("T", " ")
            time_item = QTableWidgetItem(display)
            time_item.setForeground(QColor(COLORS["muted"]))
            self.history_table.setItem(row, 0, time_item)
            target_item = QTableWidgetItem(str(entry.get("target_count", 0)))
            target_item.setTextAlignment(Qt.AlignCenter)
            target_item.setForeground(QColor(COLORS["text_soft"]))
            self.history_table.setItem(row, 1, target_item)
            level = str(entry.get("risk_level", "info"))
            badge = RiskBadge(level)
            holder = QWidget()
            holder_layout = QHBoxLayout(holder)
            holder_layout.setContentsMargins(2, 2, 2, 2)
            holder_layout.addWidget(badge)
            holder_layout.addStretch(1)
            self.history_table.setCellWidget(row, 2, holder)
            count = QTableWidgetItem(str(entry.get("finding_count", 0)))
            count.setTextAlignment(Qt.AlignCenter)
            count.setForeground(QColor(COLORS["muted"]))
            self.history_table.setItem(row, 3, count)
            time_item.setData(Qt.UserRole, entry.get("bundle_id", ""))
        self.history_table.setColumnWidth(0, 90)
        self.history_table.setColumnWidth(1, 54)
        self.history_table.setColumnWidth(2, 64)
        self.history_table.setColumnWidth(3, 50)

    def _history_open(self, row: int, _column: int) -> None:
        item = self.history_table.item(row, 0)
        if item:
            bundle_id = item.data(Qt.UserRole)
            if bundle_id:
                self.history_requested.emit(str(bundle_id))
