"""Risk findings browser with evidence, screenshot and remediation detail."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt5.QtCore import Qt, QUrl, pyqtSignal
from PyQt5.QtGui import QColor, QDesktopServices, QPixmap
from PyQt5.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ...models import (
    CATEGORY_LABELS,
    RISK_LABELS,
    Finding,
    ScanBundle,
    ScreenshotRecord,
)
from ..asset_dialog import AssetDialog
from ..icons import icon
from ..theme import COLORS, RISK_COLORS
from ..widgets import (
    Card,
    EmptyState,
    Pill,
    RiskBadge,
    SectionHeader,
    configure_table,
    divider,
    label,
    make_search,
)


class KPI(QFrame):
    def __init__(self, title: str, accent: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("CardSoft")
        self.setMinimumHeight(76)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 11, 14, 10)
        layout.setSpacing(2)
        top = QHBoxLayout()
        top.setSpacing(6)
        mark = QLabel()
        mark.setFixedSize(6, 6)
        mark.setStyleSheet(f"background:{accent};border-radius:3px;")
        top.addWidget(mark)
        top.addWidget(label(title, "TinyMuted"))
        top.addStretch(1)
        layout.addLayout(top)
        self.value = QLabel("0")
        self.value.setStyleSheet(
            f"color:{accent};font-size:23px;font-weight:700;"
        )
        layout.addWidget(self.value)

    def set_value(self, value: int) -> None:
        self.value.setText(str(value))


class ResultsPage(QWidget):
    export_requested = pyqtSignal()
    scan_requested = pyqtSignal()
    toast = pyqtSignal(str, str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.bundle: ScanBundle | None = None
        self.findings: list[Finding] = []
        self._selected: Finding | None = None
        self._build()
        self.set_bundle(None)

    # ------------------------------------------------------------------
    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(28, 20, 28, 20)
        outer.setSpacing(13)
        header = SectionHeader(
            "发现清单",
            "按风险优先级浏览证据、ML 评分与修复建议；点击行查看完整上下文。",
        )
        self.assets_button = QPushButton("资产视图")
        self.assets_button.setObjectName("Ghost")
        self.assets_button.setIcon(icon("server", COLORS["text_soft"], 14))
        self.assets_button.clicked.connect(self._open_assets)
        new_scan = QPushButton("新扫描")
        new_scan.setObjectName("Ghost")
        new_scan.setIcon(icon("plus", COLORS["text_soft"], 14))
        new_scan.clicked.connect(self.scan_requested.emit)
        export = QPushButton("导出报告")
        export.setObjectName("Primary")
        export.setIcon(icon("download", "#04241b", 14))
        export.clicked.connect(self.export_requested.emit)
        header.layout().addWidget(self.assets_button)
        header.layout().addWidget(new_scan)
        header.layout().addWidget(export)
        outer.addWidget(header)

        kpis = QHBoxLayout()
        kpis.setSpacing(10)
        self.kpi_total = KPI("总发现", COLORS["blue"])
        self.kpi_high = KPI("高危", COLORS["high"])
        self.kpi_medium = KPI("中危", COLORS["medium"])
        self.kpi_low = KPI("低危", COLORS["low"])
        for kpi in (self.kpi_total, self.kpi_high, self.kpi_medium, self.kpi_low):
            kpis.addWidget(kpi, 1)
        outer.addLayout(kpis)

        filter_bar = QFrame()
        filter_bar.setObjectName("CardSoft")
        filter_layout = QHBoxLayout(filter_bar)
        filter_layout.setContentsMargins(12, 8, 12, 8)
        filter_layout.setSpacing(8)
        self.search = make_search("搜索标题、URL、参数…")
        self.search.setFixedWidth(260)
        self.search.textChanged.connect(self._apply_filters)
        self.risk_filter = QComboBox()
        self.risk_filter.addItem("全部风险", "")
        for level in ("high", "medium", "low", "info"):
            self.risk_filter.addItem(RISK_LABELS[level], level)
        self.risk_filter.currentIndexChanged.connect(self._apply_filters)
        self.category_filter = QComboBox()
        self.category_filter.addItem("全部类型", "")
        self.category_filter.currentIndexChanged.connect(self._apply_filters)
        self.target_filter = QComboBox()
        self.target_filter.addItem("全部目标", "")
        self.target_filter.currentIndexChanged.connect(self._apply_filters)
        self.count_label = label("0 条结果", "TinyMuted")
        for widget in (self.search, self.risk_filter, self.category_filter, self.target_filter):
            filter_layout.addWidget(widget)
        filter_layout.addStretch(1)
        filter_layout.addWidget(self.count_label)
        outer.addWidget(filter_bar)

        from PyQt5.QtWidgets import QSplitter

        splitter = QSplitter(Qt.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(1)

        table_card = Card()
        table_card.body.setContentsMargins(8, 8, 8, 8)
        self.table_stack = QStackedWidget()
        self.table = QTableWidget()
        configure_table(
            self.table, ["风险", "类型", "标题", "目标", "置信度", "评分"]
        )
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.setColumnWidth(0, 68)
        self.table.setColumnWidth(1, 82)
        self.table.setColumnWidth(3, 140)
        self.table.setColumnWidth(4, 66)
        self.table.setColumnWidth(5, 52)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        self.table.cellDoubleClicked.connect(self._open_selected)
        self.empty = EmptyState(
            "还没有可分析的结果",
            "完成一次扫描后，发现项会按 ML 风险评分自动排序。",
            icon_name="results",
            action_text="开始扫描",
        )
        if self.empty.action_button:
            self.empty.action_button.clicked.connect(self.scan_requested.emit)
        self.table_stack.addWidget(self.table)
        self.table_stack.addWidget(self.empty)
        table_card.body.addWidget(self.table_stack)
        splitter.addWidget(table_card)

        splitter.addWidget(self._build_detail())
        splitter.setStretchFactor(0, 5)
        splitter.setStretchFactor(1, 4)
        splitter.setSizes([690, 480])
        outer.addWidget(splitter, 1)

    def _build_detail(self) -> QWidget:
        card = Card()
        card.body.setContentsMargins(8, 8, 8, 8)
        self.detail_stack = QStackedWidget()
        self.detail_empty = EmptyState(
            "选择一条发现",
            "查看完整证据、图像取证、ML 概率与修复建议。",
            icon_name="alert",
        )
        self.detail_scroll = QScrollArea()
        self.detail_scroll.setWidgetResizable(True)
        self.detail_scroll.setFrameShape(QFrame.NoFrame)
        self.detail_scroll.setObjectName("PageScroll")
        self.detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.detail_content = QWidget()
        self.detail_content.setObjectName("Page")
        self.detail_content.setMinimumWidth(1)
        self.detail_layout = QVBoxLayout(self.detail_content)
        self.detail_layout.setContentsMargins(14, 12, 14, 16)
        self.detail_layout.setSpacing(11)
        self.detail_scroll.setWidget(self.detail_content)
        self.detail_stack.addWidget(self.detail_empty)
        self.detail_stack.addWidget(self.detail_scroll)
        card.body.addWidget(self.detail_stack)
        self._build_detail_widgets()
        return card

    def _build_detail_widgets(self) -> None:
        head = QHBoxLayout()
        self.detail_badge = RiskBadge("info")
        head.addWidget(self.detail_badge, 0, Qt.AlignTop)
        self.detail_category = Pill("")
        head.addWidget(self.detail_category, 0, Qt.AlignTop)
        head.addStretch(1)
        self.detail_score = QLabel("--")
        self.detail_score.setStyleSheet(
            "color:#f3f9ff;font-size:25px;font-weight:700;"
        )
        head.addWidget(self.detail_score, 0, Qt.AlignTop)
        score_label = label("/100", "TinyMuted")
        score_label.setContentsMargins(0, 0, 0, 5)
        head.addWidget(score_label, 0, Qt.AlignBottom)
        self.detail_layout.addLayout(head)
        self.detail_title = label("", "SectionTitle")
        self.detail_title.setWordWrap(True)
        self.detail_title.setMinimumWidth(1)
        self.detail_title.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.detail_layout.addWidget(self.detail_title)
        url_row = QHBoxLayout()
        self.detail_url = label("", "TinyMuted")
        self.detail_url.setWordWrap(True)
        self.detail_url.setMinimumWidth(1)
        self.detail_url.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.detail_url.setTextInteractionFlags(Qt.TextSelectableByMouse)
        url_row.addWidget(self.detail_url, 1)
        self.open_button = QPushButton("打开页面")
        self.open_button.setObjectName("Ghost")
        self.open_button.setIcon(icon("external", COLORS["muted"], 13))
        self.open_button.clicked.connect(self._open_selected)
        url_row.addWidget(self.open_button)
        self.detail_layout.addLayout(url_row)
        meta_row = QHBoxLayout()
        meta_row.setSpacing(7)
        self.meta_confidence = Pill("置信度 --")
        self.meta_method = Pill("--")
        self.meta_source = Pill("--")
        for pill in (self.meta_confidence, self.meta_method, self.meta_source):
            meta_row.addWidget(pill)
        meta_row.addStretch(1)
        self.detail_layout.addLayout(meta_row)
        self.detail_layout.addWidget(divider())
        self.detail_description = label("", "Muted")
        self.detail_description.setWordWrap(True)
        self.detail_description.setMinimumWidth(1)
        self.detail_description.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.detail_layout.addWidget(self.detail_description)
        self.detail_layout.addWidget(label("证据", "CardTitle"))
        self.evidence = QTextEdit()
        self.evidence.setObjectName("Evidence")
        self.evidence.setReadOnly(True)
        self.evidence.setMinimumHeight(160)
        self.evidence.setMaximumHeight(230)
        self.detail_layout.addWidget(self.evidence)
        self.ml_row = QHBoxLayout()
        self.ml_row.setSpacing(8)
        self.ml_label = label("ML 概率", "TinyMuted")
        self.ml_row.addWidget(self.ml_label)
        self.ml_detail = label("—", "TinyMuted")
        self.ml_row.addWidget(self.ml_detail, 1)
        self.detail_layout.addLayout(self.ml_row)
        self.detail_layout.addWidget(label("修复建议", "CardTitle"))
        self.recommendation = label("", "Muted")
        self.recommendation.setWordWrap(True)
        self.recommendation.setMinimumWidth(1)
        self.recommendation.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.detail_layout.addWidget(self.recommendation)
        self.screenshot_frame = QFrame()
        self.screenshot_frame.setObjectName("ScreenshotFrame")
        shot_layout = QVBoxLayout(self.screenshot_frame)
        shot_layout.setContentsMargins(10, 10, 10, 10)
        shot_layout.setSpacing(6)
        shot_head = QHBoxLayout()
        shot_head.addWidget(label("截图取证", "CardTitle"))
        shot_head.addStretch(1)
        self.shot_badge = Pill("")
        shot_head.addWidget(self.shot_badge)
        shot_layout.addLayout(shot_head)
        self.shot_image = QLabel()
        self.shot_image.setAlignment(Qt.AlignCenter)
        self.shot_image.setMinimumHeight(160)
        self.shot_image.setStyleSheet("color:#536a85;background:#081421;border-radius:7px;")
        shot_layout.addWidget(self.shot_image)
        self.shot_note = label("", "TinyMuted")
        self.shot_note.setWordWrap(True)
        shot_layout.addWidget(self.shot_note)
        self.detail_layout.addWidget(self.screenshot_frame)
        self.detail_layout.addStretch(1)
        # Put visual evidence immediately after the description so it is visible
        # without scrolling; the textual evidence remains below it.
        self.detail_layout.removeWidget(self.screenshot_frame)
        self.detail_layout.insertWidget(6, self.screenshot_frame)

    # ------------------------------------------------------------------
    def set_bundle(self, bundle: ScanBundle | None) -> None:
        self.bundle = bundle
        results = bundle.results if bundle else []
        self.findings = sorted(
            [finding for result in results for finding in result.findings],
            key=lambda item: (item.risk_score, item.confidence),
            reverse=True,
        )
        self._refresh_kpis()
        self._refresh_filter_options()
        self._apply_filters()
        self.assets_button.setEnabled(bool(bundle and bundle.results))
        if not self.findings:
            self.detail_stack.setCurrentIndex(0)

    def _refresh_kpis(self) -> None:
        high = sum(1 for f in self.findings if f.risk_level == "high")
        medium = sum(1 for f in self.findings if f.risk_level == "medium")
        low = sum(1 for f in self.findings if f.risk_level == "low")
        self.kpi_total.set_value(len(self.findings))
        self.kpi_high.set_value(high)
        self.kpi_medium.set_value(medium)
        self.kpi_low.set_value(low)

    def _refresh_filter_options(self) -> None:
        current_category = self.category_filter.currentData()
        current_target = self.target_filter.currentData()
        self.category_filter.blockSignals(True)
        self.target_filter.blockSignals(True)
        self.category_filter.clear()
        self.category_filter.addItem("全部类型", "")
        categories = sorted({f.category for f in self.findings})
        for category in categories:
            self.category_filter.addItem(
                CATEGORY_LABELS.get(category, category), category
            )
        self.target_filter.clear()
        self.target_filter.addItem("全部目标", "")
        targets = sorted({f.target_url for f in self.findings})
        for url in targets:
            display = url.replace("https://", "").replace("http://", "").rstrip("/")
            self.target_filter.addItem(display[:46], url)
        for combo, value in (
            (self.category_filter, current_category),
            (self.target_filter, current_target),
        ):
            index = combo.findData(value)
            if index >= 0:
                combo.setCurrentIndex(index)
        self.category_filter.blockSignals(False)
        self.target_filter.blockSignals(False)

    def _filtered(self) -> list[Finding]:
        needle = self.search.text().strip().lower()
        risk = self.risk_filter.currentData()
        category = self.category_filter.currentData()
        target = self.target_filter.currentData()
        result: list[Finding] = []
        for finding in self.findings:
            if risk and finding.risk_level != risk:
                continue
            if category and finding.category != category:
                continue
            if target and finding.target_url != target:
                continue
            haystack = " ".join(
                [
                    finding.title,
                    finding.url,
                    finding.target_url,
                    finding.category_label,
                    str(finding.metadata.get("parameter", "")),
                    finding.evidence,
                ]
            ).lower()
            if needle and needle not in haystack:
                continue
            result.append(finding)
        return result

    def _apply_filters(self, *_args) -> None:
        if not hasattr(self, "table"):
            return
        filtered = self._filtered()
        self.count_label.setText(f"{len(filtered)} / {len(self.findings)} 条结果")
        self.table.setRowCount(0)
        if not filtered:
            self.table_stack.setCurrentIndex(1)
            self.detail_stack.setCurrentIndex(0)
            return
        self.table_stack.setCurrentIndex(0)
        self.table.setRowCount(len(filtered))
        for row, finding in enumerate(filtered):
            holder = QWidget()
            holder_layout = QHBoxLayout(holder)
            holder_layout.setContentsMargins(5, 3, 4, 3)
            holder_layout.addWidget(RiskBadge(finding.risk_level))
            holder_layout.addStretch(1)
            self.table.setCellWidget(row, 0, holder)
            category = QTableWidgetItem(finding.category_label)
            category.setForeground(QColor(COLORS["muted"]))
            category.setData(Qt.UserRole, finding.id)
            self.table.setItem(row, 1, category)
            title = QTableWidgetItem(finding.title)
            title.setForeground(QColor(COLORS["text"]))
            title.setData(Qt.UserRole, finding.id)
            self.table.setItem(row, 2, title)
            target = QTableWidgetItem(
                finding.target_url.replace("https://", "").replace("http://", "").rstrip("/")
            )
            target.setForeground(QColor(COLORS["faint"]))
            target.setData(Qt.UserRole, finding.id)
            self.table.setItem(row, 3, target)
            confidence = QTableWidgetItem(f"{finding.confidence:.0%}")
            confidence.setTextAlignment(Qt.AlignCenter)
            confidence.setForeground(QColor(COLORS["muted"]))
            confidence.setData(Qt.UserRole, finding.id)
            self.table.setItem(row, 4, confidence)
            score = QTableWidgetItem(f"{finding.risk_score * 100:.0f}")
            score.setTextAlignment(Qt.AlignCenter)
            score.setForeground(QColor(RISK_COLORS.get(finding.risk_level, COLORS["info"])))
            score.setData(Qt.UserRole, finding.id)
            self.table.setItem(row, 5, score)
        self.table.selectRow(0)

    def _selection_changed(self) -> None:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows:
            return
        row = rows[0].row()
        item = self.table.item(row, 1)
        if not item:
            return
        finding_id = item.data(Qt.UserRole)
        finding = next((f for f in self.findings if f.id == finding_id), None)
        if finding:
            self._show_detail(finding)

    def _show_detail(self, finding: Finding) -> None:
        self._selected = finding
        self.detail_stack.setCurrentIndex(1)
        self.detail_badge.set_risk(finding.risk_level)
        self.detail_category.setText(finding.category_label)
        self.detail_category.setObjectName("Pill")
        self.detail_category.style().unpolish(self.detail_category)
        self.detail_category.style().polish(self.detail_category)
        self.detail_score.setText(f"{finding.risk_score * 100:.0f}")
        self.detail_score.setStyleSheet(
            f"color:{RISK_COLORS.get(finding.risk_level, COLORS['text'])};"
            "font-size:25px;font-weight:700;"
        )
        self.detail_title.setText(finding.title)
        url = finding.url or finding.target_url
        display_url = url if len(url) <= 92 else url[:89] + "…"
        self.detail_url.setText(display_url)
        self.detail_url.setToolTip(url)
        self.meta_confidence.setText(f"置信度 {finding.confidence:.0%}")
        if finding.category == "image":
            method = "视觉分析"
            parameter = "图像特征"
        elif finding.category == "port":
            method = "TCP"
            parameter = "服务指纹"
        else:
            method = str(finding.metadata.get("method", "GET"))
            parameter = str(finding.metadata.get("parameter", finding.category_label))
        self.meta_method.setText(f"{method} · {parameter}")
        self.meta_source.setText(str(finding.metadata.get("source", "自动发现")))
        self.detail_description.setText(finding.description)
        self.evidence.setPlainText(finding.evidence or "（无额外证据）")
        probabilities = finding.metadata.get("ml_probabilities") or {}
        if probabilities:
            parts = []
            for level in ("high", "medium", "low"):
                if level in probabilities:
                    parts.append(f"{RISK_LABELS[level]} {float(probabilities[level]):.0%}")
            self.ml_detail.setText("　".join(parts))
        else:
            self.ml_detail.setText("—")
        self.recommendation.setText(finding.recommendation or "暂无建议")
        self._show_screenshot(finding)

    def _find_screenshot(self, finding: Finding) -> ScreenshotRecord | None:
        if not self.bundle:
            return None
        for result in self.bundle.results:
            for shot in result.screenshots:
                if shot.page_url == finding.url:
                    return shot
        for result in self.bundle.results:
            for shot in result.screenshots:
                if shot.label in ("login", "error") and finding.category == "image":
                    return shot
        return None

    def _show_screenshot(self, finding: Finding) -> None:
        shot = self._find_screenshot(finding)
        path = ""
        if shot:
            path = shot.annotated_path or shot.image_path
        elif finding.metadata.get("image"):
            path = str(finding.metadata["image"])
        if not path or not Path(path).is_file():
            self.screenshot_frame.setVisible(False)
            return
        pixmap = QPixmap(path)
        if pixmap.isNull():
            self.screenshot_frame.setVisible(False)
            return
        self.screenshot_frame.setVisible(True)
        scaled = pixmap.scaled(
            400,
            250,
            Qt.KeepAspectRatio,
            Qt.SmoothTransformation,
        )
        self.shot_image.setPixmap(scaled)
        if shot:
            self.shot_badge.setText(
                f"{shot.label_text} {shot.confidence:.0%}"
                + (" · 降级" if shot.fallback else "")
            )
            self.shot_badge.setObjectName("PillAccent" if shot.label != "normal" else "Pill")
            self.shot_badge.style().unpolish(self.shot_badge)
            self.shot_badge.style().polish(self.shot_badge)
            self.shot_note.setText("；".join(shot.reasons))

    def _open_selected(self, *_args) -> None:
        finding = self._selected
        if not finding:
            return
        url = finding.url or finding.target_url
        if url:
            QDesktopServices.openUrl(QUrl(url))
            self.toast.emit("已在系统浏览器中打开页面", "info")

    def _open_assets(self) -> None:
        if not self.bundle or not self.bundle.results:
            self.toast.emit("暂无可查看的扫描资产", "warning")
            return
        AssetDialog(self.bundle, self).exec_()
