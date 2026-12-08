"""Report export center and local scan history."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtGui import QColor
from PyQt5.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ...models import RISK_LABELS, ScanBundle
from ...report import ReportExporter
from ..icons import icon
from ..theme import COLORS, RISK_COLORS
from ..widgets import (
    Card,
    EmptyState,
    Pill,
    RiskBadge,
    ScrollPage,
    SectionHeader,
    configure_table,
    divider,
    label,
)


class ReportStat(QWidget):
    def __init__(self, title: str, value: str = "—", parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        self.value = QLabel(value)
        self.value.setStyleSheet("color:#ecf5ff;font-size:21px;font-weight:700;")
        self.title = label(title, "TinyMuted")
        layout.addWidget(self.value)
        layout.addWidget(self.title)

    def set_value(self, value: Any) -> None:
        self.value.setText(str(value))


class ReportsPage(ScrollPage):
    export_requested = pyqtSignal(str)
    load_history = pyqtSignal(str)
    open_reports_dir = pyqtSignal()
    new_scan = pyqtSignal()

    def __init__(self, paths, parent: QWidget | None = None):
        super().__init__(parent)
        self.paths = paths
        self.bundle: ScanBundle | None = None
        self.history: list[dict[str, Any]] = []
        self._build()
        self.set_data(None, [])

    def _build(self) -> None:
        header = SectionHeader(
            "报告交付",
            "生成 TXT / Markdown 交付物，截图会自动打包到报告同级 assets 目录。",
        )
        open_dir = QPushButton("打开报告目录")
        open_dir.setObjectName("Ghost")
        open_dir.setIcon(icon("folder", COLORS["muted"], 14))
        open_dir.clicked.connect(self.open_reports_dir.emit)
        header.layout().addWidget(open_dir)
        self.body.addWidget(header)

        self.report_card = Card()
        top = QHBoxLayout()
        icon_frame = QFrame()
        icon_frame.setFixedSize(52, 52)
        icon_frame.setStyleSheet(
            "background:#122c2c;border:1px solid #215149;border-radius:12px;"
        )
        icon_layout = QVBoxLayout(icon_frame)
        icon_layout.setContentsMargins(0, 0, 0, 0)
        glyph = QLabel()
        glyph.setPixmap(icon("report", COLORS["accent"], 24).pixmap(24, 24))
        glyph.setAlignment(Qt.AlignCenter)
        icon_layout.addWidget(glyph)
        top.addWidget(icon_frame)
        title_box = QVBoxLayout()
        title_box.setSpacing(3)
        self.report_title = label("暂无扫描报告", "SectionTitle")
        self.report_title.setStyleSheet("font-size:17px;")
        title_box.addWidget(self.report_title)
        self.report_subtitle = label(
            "完成一次扫描后，可导出可交付的风险报告。", "Muted"
        )
        title_box.addWidget(self.report_subtitle)
        top.addLayout(title_box, 1)
        self.risk_badge = RiskBadge("info")
        top.addWidget(self.risk_badge)
        top.addWidget(Pill("TXT / MD", "accent"))
        self.report_card.body.addLayout(top)
        self.report_card.body.addWidget(divider())
        stats = QHBoxLayout()
        self.stat_targets = ReportStat("目标")
        self.stat_findings = ReportStat("发现")
        self.stat_high = ReportStat("高危")
        self.stat_screens = ReportStat("截图")
        self.stat_requests = ReportStat("请求")
        for stat in (
            self.stat_targets,
            self.stat_findings,
            self.stat_high,
            self.stat_screens,
            self.stat_requests,
        ):
            stats.addWidget(stat, 1)
        self.report_card.body.addLayout(stats)
        actions = QHBoxLayout()
        self.export_md = QPushButton("导出 Markdown")
        self.export_md.setObjectName("Primary")
        self.export_md.setIcon(icon("download", "#04241b", 14))
        self.export_md.setMinimumWidth(150)
        self.export_md.clicked.connect(lambda: self.export_requested.emit("md"))
        self.export_txt = QPushButton("导出 TXT")
        self.export_txt.setObjectName("Ghost")
        self.export_txt.setIcon(icon("download", COLORS["muted"], 14))
        self.export_txt.clicked.connect(lambda: self.export_requested.emit("txt"))
        self.auto_note = label("", "TinyMuted")
        actions.addWidget(self.export_md)
        actions.addWidget(self.export_txt)
        actions.addSpacing(10)
        actions.addWidget(self.auto_note, 1)
        self.new_scan_btn = QPushButton("再扫一次")
        self.new_scan_btn.setObjectName("LinkButton")
        self.new_scan_btn.clicked.connect(self.new_scan.emit)
        actions.addWidget(self.new_scan_btn)
        self.report_card.body.addLayout(actions)
        self.body.addWidget(self.report_card)

        row = QHBoxLayout()
        row.setSpacing(14)
        preview_card = Card()
        p_header = QHBoxLayout()
        p_header.addWidget(label("报告预览", "CardTitle"))
        p_header.addStretch(1)
        p_header.addWidget(Pill("MARKDOWN"))
        preview_card.body.addLayout(p_header)
        self.preview_stack = QStackedWidget()
        self.preview = QPlainTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setMinimumHeight(330)
        self.preview.setStyleSheet(
            "background:#081522;border:1px solid #1b3047;border-radius:9px;"
            "font-family:'Cascadia Mono','Consolas';font-size:10px;color:#93abc2;"
            "padding:8px;"
        )
        preview_empty = EmptyState(
            "报告预览待生成",
            "扫描完成后，这里会展示 Markdown 报告的本地预览。",
            icon_name="report",
        )
        self.preview_stack.addWidget(self.preview)
        self.preview_stack.addWidget(preview_empty)
        preview_card.body.addWidget(self.preview_stack)
        row.addWidget(preview_card, 7)

        history_card = Card()
        h_header = QHBoxLayout()
        h_header.addWidget(label("历史扫描", "CardTitle"))
        h_header.addStretch(1)
        self.history_count = Pill("0 RUNS")
        h_header.addWidget(self.history_count)
        history_card.body.addLayout(h_header)
        note = label("双击任意历史记录即可载入结果并重新导出。", "TinyMuted")
        note.setWordWrap(True)
        history_card.body.addWidget(note)
        self.history_stack = QStackedWidget()
        self.history_table = QTableWidget()
        configure_table(self.history_table, ["时间", "目标", "风险", "发现"])
        self.history_table.setSelectionMode(QTableWidget.SingleSelection)
        self.history_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.history_table.setColumnWidth(1, 54)
        self.history_table.setColumnWidth(2, 62)
        self.history_table.setColumnWidth(3, 52)
        self.history_table.setMinimumHeight(280)
        self.history_table.cellDoubleClicked.connect(self._load_row)
        h_empty = EmptyState(
            "暂无历史记录",
            "扫描历史自动保存在本机，最多保留 30 条。",
            icon_name="clock",
        )
        self.history_stack.addWidget(self.history_table)
        self.history_stack.addWidget(h_empty)
        history_card.body.addWidget(self.history_stack)
        load_btn = QPushButton("载入所选")
        load_btn.setObjectName("Ghost")
        load_btn.setIcon(icon("refresh", COLORS["muted"], 14))
        load_btn.clicked.connect(self._load_selected)
        history_card.body.addWidget(load_btn, 0, Qt.AlignRight)
        row.addWidget(history_card, 4)
        self.body.addLayout(row)

        notes = Card(soft=True)
        notes_header = QHBoxLayout()
        notes_header.addWidget(label("报告包含", "CardTitle"))
        notes_header.addStretch(1)
        notes_header.addWidget(Pill("LOCAL OUTPUT"))
        notes.body.addLayout(notes_header)
        items = QHBoxLayout()
        items.setSpacing(12)
        for title, text in (
            ("风险摘要", "等级、评分、优先修复清单"),
            ("证据链", "请求、Payload、响应片段"),
            ("资产面", "端口、目录、页面与表单"),
            ("视觉取证", "截图、图像识别结论与依据"),
        ):
            box = QFrame()
            box.setObjectName("Inset")
            box_layout = QVBoxLayout(box)
            box_layout.setContentsMargins(12, 10, 12, 10)
            box_layout.setSpacing(3)
            box_layout.addWidget(label(title, "CardTitle"))
            detail = label(text, "TinyMuted")
            detail.setWordWrap(True)
            box_layout.addWidget(detail)
            items.addWidget(box, 1)
        notes.body.addLayout(items)
        self.body.addWidget(notes)
        self.body.addStretch(1)

    # ------------------------------------------------------------------
    def set_data(self, bundle: ScanBundle | None, history: list[dict[str, Any]]) -> None:
        self.bundle = bundle
        self.history = history
        self._update_report()
        self._update_history()

    def _update_report(self) -> None:
        enabled = bool(self.bundle and self.bundle.results)
        self.export_md.setEnabled(enabled)
        self.export_txt.setEnabled(enabled)
        self.new_scan_btn.setVisible(enabled)
        if not enabled or not self.bundle:
            self.report_title.setText("暂无扫描报告")
            self.report_subtitle.setText("完成一次扫描后，可导出可交付的风险报告。")
            self.risk_badge.set_risk("info")
            for stat in (
                self.stat_targets,
                self.stat_findings,
                self.stat_high,
                self.stat_screens,
                self.stat_requests,
            ):
                stat.set_value("—")
            self.preview_stack.setCurrentIndex(1)
            self.auto_note.setText("")
            return
        bundle = self.bundle
        targets = len(bundle.results)
        self.report_title.setText(
            f"{bundle.targets[0].host} 等 {targets} 个目标的扫描报告"
            if targets > 1
            else f"{bundle.targets[0].host} 的扫描报告"
        )
        self.report_subtitle.setText(
            f"生成于 {bundle.finished_at[:16].replace('T', ' ')} · "
            f"会话 {bundle.bundle_id[:14]} · 本地保存"
        )
        self.risk_badge.set_risk(bundle.risk_level)
        self.stat_targets.set_value(targets)
        self.stat_findings.set_value(bundle.total_findings)
        self.stat_high.set_value(bundle.high_count)
        self.stat_screens.set_value(sum(len(r.screenshots) for r in bundle.results))
        self.stat_requests.set_value(sum(r.request_count for r in bundle.results))
        options = bundle.options
        if options.get("auto_report"):
            self.auto_note.setText("自动导出已开启 · 可在扫描中心关闭")
        else:
            self.auto_note.setText("导出时自动复制截图到 assets")
        try:
            markdown = ReportExporter(bundle).preview_markdown(max_chars=15000)
            self.preview.setPlainText(markdown)
            self.preview_stack.setCurrentIndex(0)
        except Exception:
            self.preview_stack.setCurrentIndex(1)

    def _update_history(self) -> None:
        self.history_count.setText(f"{len(self.history)} RUNS")
        entries = self.history[:10]
        if not entries:
            self.history_stack.setCurrentIndex(1)
            return
        self.history_stack.setCurrentIndex(0)
        self.history_table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            stamp = str(entry.get("finished_at") or entry.get("started_at") or "")
            try:
                display = datetime.fromisoformat(stamp).strftime("%m-%d %H:%M")
            except ValueError:
                display = stamp[5:16].replace("T", " ")
            time_item = QTableWidgetItem(display)
            time_item.setData(Qt.UserRole, entry.get("bundle_id", ""))
            time_item.setForeground(QColor(COLORS["muted"]))
            self.history_table.setItem(row, 0, time_item)
            count_item = QTableWidgetItem(str(entry.get("target_count", 0)))
            count_item.setTextAlignment(Qt.AlignCenter)
            count_item.setForeground(QColor(COLORS["text_soft"]))
            self.history_table.setItem(row, 1, count_item)
            level = str(entry.get("risk_level", "info"))
            badge = RiskBadge(level)
            holder = QWidget()
            holder_layout = QHBoxLayout(holder)
            holder_layout.setContentsMargins(2, 3, 2, 3)
            holder_layout.addWidget(badge)
            holder_layout.addStretch(1)
            self.history_table.setCellWidget(row, 2, holder)
            findings = QTableWidgetItem(str(entry.get("finding_count", 0)))
            findings.setTextAlignment(Qt.AlignCenter)
            findings.setForeground(QColor(COLORS["muted"]))
            self.history_table.setItem(row, 3, findings)

    def _load_row(self, row: int, _column: int) -> None:
        item = self.history_table.item(row, 0)
        if item:
            bundle_id = str(item.data(Qt.UserRole) or "")
            if bundle_id:
                self.load_history.emit(bundle_id)

    def _load_selected(self) -> None:
        rows = self.history_table.selectionModel().selectedRows()
        if not rows:
            return
        self._load_row(rows[0].row(), 0)
