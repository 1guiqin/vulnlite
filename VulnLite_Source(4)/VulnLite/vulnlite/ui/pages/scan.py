"""Scan configuration and live execution console."""

from __future__ import annotations

import time
from typing import Any

from PyQt5.QtCore import Qt, QTimer, pyqtSignal
from PyQt5.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from ...config import find_browser
from ...directory import load_dictionary
from ...dirsearch_scanner import DIRSEARCH_VERSION, dirsearch_available
from ...models import ScanOptions, Target
from ...port_scanner import ports_for_preset
from ...risk_model import RiskModel
from ..dialogs import ask_confirm
from ..icons import icon
from ..theme import COLORS
from ..widgets import (
    Card,
    LogConsole,
    Pill,
    SectionHeader,
    StageList,
    label,
)


STAGE_ROWS = [
    ("ports", "端口探测"),
    ("crawl", "网页爬虫"),
    ("directory", "目录爆破"),
    ("sqli", "SQL 注入检测"),
    ("xss", "XSS 检测"),
    ("screenshots", "截图与图像识别"),
    ("ml", "ML 风险分级"),
]


class MiniMetric(QWidget):
    def __init__(self, title: str, value: str = "0", parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        self.value = QLabel(value)
        self.value.setStyleSheet("color:#eaf4ff;font-size:16px;font-weight:700;")
        self.title = label(title, "TinyMuted")
        layout.addWidget(self.value)
        layout.addWidget(self.title)


class ScanPage(QWidget):
    scan_requested = pyqtSignal(object, object)
    cancel_requested = pyqtSignal()
    targets_requested = pyqtSignal()
    toast = pyqtSignal(str, str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.targets: list[Target] = []
        self.running = False
        self._started_at = 0.0
        self._elapsed_timer = QTimer(self)
        self._elapsed_timer.setInterval(1000)
        self._elapsed_timer.timeout.connect(self._tick_elapsed)
        self._targets_initialized = False
        self._updating_targets = False
        self._known_target_ids: set[str] = set()
        self._build()
        self._refresh_port_hint()
        self._write_welcome()

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------
    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(28, 20, 28, 20)
        outer.setSpacing(13)
        header = SectionHeader(
            "新建扫描",
            "配置本轮检测范围；本地流水线会依次完成发现、验证、取证与风险分级。",
        )
        self.model_pill = Pill("RISKNET V1", "accent")
        header.layout().addWidget(self.model_pill)
        outer.addWidget(header)

        splitter = QSplitter(Qt.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(1)
        splitter.addWidget(self._build_config())
        splitter.addWidget(self._build_live_panel())
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([730, 430])
        outer.addWidget(splitter, 1)

        footer = QFrame()
        footer.setObjectName("CardSoft")
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(16, 11, 14, 11)
        footer_layout.setSpacing(10)
        lock = QLabel()
        lock.setPixmap(icon("shield", COLORS["medium"], 20).pixmap(20, 20))
        footer_layout.addWidget(lock)
        self.auth_check = QCheckBox(
            "我确认已获得目标所有者的明确授权，且理解扫描会产生目标侧日志与告警。"
        )
        self.auth_check.setStyleSheet("font-size:11px;")
        footer_layout.addWidget(self.auth_check, 1)
        self.cancel_button = QPushButton("停止扫描")
        self.cancel_button.setObjectName("Danger")
        self.cancel_button.setIcon(icon("stop", COLORS["high"], 14))
        self.cancel_button.setVisible(False)
        self.cancel_button.clicked.connect(self._cancel_clicked)
        self.start_button = QPushButton("开始扫描")
        self.start_button.setObjectName("Primary")
        self.start_button.setIcon(icon("play", "#04241b", 15))
        self.start_button.setMinimumWidth(128)
        self.start_button.setCursor(Qt.PointingHandCursor)
        self.start_button.clicked.connect(self._start_clicked)
        footer_layout.addWidget(self.cancel_button, 0, Qt.AlignVCenter)
        footer_layout.addWidget(self.start_button, 0, Qt.AlignVCenter)
        outer.addWidget(footer)

    def _build_config(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setObjectName("PageScroll")
        content = QWidget()
        content.setObjectName("Page")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 0, 10, 8)
        layout.setSpacing(12)

        layout.addWidget(self._target_card())
        layout.addWidget(self._port_card())
        layout.addWidget(self._web_card())
        layout.addWidget(self._directory_card())
        layout.addWidget(self._injection_card())
        layout.addWidget(self._vision_card())
        layout.addWidget(self._advanced_card())
        layout.addStretch(1)
        scroll.setWidget(content)
        return scroll

    def _card(self, title: str, subtitle: str, switch_text: str) -> tuple[Card, QCheckBox, QVBoxLayout]:
        card = Card()
        header = QHBoxLayout()
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(label(title, "CardTitle"))
        text.addWidget(label(subtitle, "TinyMuted"))
        header.addLayout(text)
        header.addStretch(1)
        switch = QCheckBox(switch_text)
        switch.setChecked(True)
        header.addWidget(switch)
        card.body.addLayout(header)
        body = QVBoxLayout()
        body.setSpacing(9)
        card.body.addLayout(body)
        return card, switch, body

    def _target_card(self) -> Card:
        card = Card()
        header = QHBoxLayout()
        header.addWidget(label("目标范围", "CardTitle"))
        header.addStretch(1)
        self.target_count_label = label("0 个目标", "TinyMuted")
        header.addWidget(self.target_count_label)
        select_all = QPushButton("全选")
        select_all.setObjectName("LinkButton")
        select_all.clicked.connect(lambda: self._check_all(True))
        select_none = QPushButton("清空")
        select_none.setObjectName("LinkButton")
        select_none.clicked.connect(lambda: self._check_all(False))
        header.addWidget(select_all)
        header.addWidget(select_none)
        card.body.addLayout(header)
        self.target_list = QListWidget()
        self.target_list.setMinimumHeight(108)
        self.target_list.setMaximumHeight(138)
        self.target_list.itemChanged.connect(self._target_selection_changed)
        card.body.addWidget(self.target_list)
        self.no_targets_box = QFrame()
        self.no_targets_box.setObjectName("Inset")
        box_layout = QHBoxLayout(self.no_targets_box)
        box_layout.setContentsMargins(12, 9, 12, 9)
        box_layout.setSpacing(8)
        warning = QLabel()
        warning.setPixmap(icon("alert", COLORS["medium"], 16).pixmap(16, 16))
        box_layout.addWidget(warning)
        box_layout.addWidget(
            label("尚无目标。先添加授权资产，再配置本轮扫描。", "Muted"), 1
        )
        go = QPushButton("去添加")
        go.setObjectName("Ghost")
        go.clicked.connect(self.targets_requested.emit)
        box_layout.addWidget(go)
        card.body.addWidget(self.no_targets_box)
        return card

    def _port_card(self) -> Card:
        card, self.port_switch, body = self._card(
            "端口探测",
            "TCP Connect + 轻量 Banner / HTTP 指纹，识别开放端口与常见服务。",
            "启用",
        )
        row = QHBoxLayout()
        row.setSpacing(8)
        self.port_preset = QComboBox()
        for text, key in (
            ("常用端口", "common"),
            ("Web 常用", "web"),
            ("Top 100", "top100"),
            ("自定义", "custom"),
        ):
            self.port_preset.addItem(text, key)
        self.port_preset.setMinimumWidth(132)
        self.port_preset.currentIndexChanged.connect(self._refresh_port_hint)
        row.addWidget(self.port_preset)
        self.custom_ports = QLineEdit("80,443,8000-8010")
        self.custom_ports.setVisible(False)
        self.custom_ports.setPlaceholderText("80,443,8000-8010")
        row.addWidget(self.custom_ports, 1)
        row.addStretch(1)
        self.port_hint = label("", "TinyMuted")
        row.addWidget(self.port_hint)
        body.addLayout(row)
        self.port_switch.toggled.connect(
            lambda on: (self.port_preset.setEnabled(on), self.custom_ports.setEnabled(on))
        )
        return card

    def _web_card(self) -> Card:
        card, self.crawl_switch, body = self._card(
            "网页爬虫",
            "同源抓取 HTML 页面、链接、表单与带参 URL，自动限制页面数量。",
            "启用",
        )
        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(8)
        grid.addWidget(label("爬取深度", "FilterLabel"), 0, 0)
        grid.addWidget(label("最多页面", "FilterLabel"), 0, 1)
        self.depth_spin = QSpinBox()
        self.depth_spin.setRange(0, 5)
        self.depth_spin.setValue(2)
        self.depth_spin.setSuffix(" 层")
        self.pages_spin = QSpinBox()
        self.pages_spin.setRange(4, 60)
        self.pages_spin.setValue(16)
        self.pages_spin.setSuffix(" 页")
        grid.addWidget(self.depth_spin, 1, 0)
        grid.addWidget(self.pages_spin, 1, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        body.addLayout(grid)
        hint = label(
            "只抓取与目标同主机、同端口的资源；跳过图片、脚本、登出和删除类链接。",
            "TinyMuted",
        )
        hint.setWordWrap(True)
        body.addWidget(hint)
        self.crawl_switch.toggled.connect(self._toggle_crawl)
        return card

    def _directory_card(self) -> Card:
        available = dirsearch_available()
        card, self.dir_switch, body = self._card(
            f"目录爆破 · dirsearch {DIRSEARCH_VERSION}",
            "调用 dirsearch 官方 Fuzzer 引擎执行路径字典探测，依据 200 / 301 / 403 等状态判断存在性。",
            "启用",
        )
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(
            Pill(
                f"DIRSEARCH {DIRSEARCH_VERSION}",
                "accent" if available else "warn",
            )
        )
        row.addWidget(Pill(f"{len(load_dictionary())} PATHS"))
        row.addWidget(Pill("200 / 301 / 403"))
        row.addWidget(Pill("SOFT-404 FILTER"))
        row.addStretch(1)
        body.addLayout(row)
        if available:
            note_text = (
                "使用 dirsearch 的 DirsearchFuzzer API，而不是重复实现请求循环；"
                "包含 /admin、/backup、/login.php、/.env 等路径。"
                "全部 108 条请求结果都会列入“资产视图 → 全部路径”，"
                "包括 404 与 soft-404；VulnLite 仍负责范围校验、有效命中统计、"
                "风险分级和报告。"
            )
        else:
            note_text = (
                "当前 Python 环境未安装 dirsearch，将临时回退到内置扫描器。"
                "请执行 pip install -r requirements.txt 后重启程序以启用 dirsearch。"
            )
        note = label(note_text, "TinyMuted")
        note.setWordWrap(True)
        body.addWidget(note)
        return card

    def _injection_card(self) -> Card:
        card = Card()
        header = QHBoxLayout()
        header.addWidget(label("注入检测", "CardTitle"))
        header.addStretch(1)
        header.addWidget(Pill("只读 Payload"))
        card.body.addLayout(header)
        row = QHBoxLayout()
        row.setSpacing(24)
        self.sqli_check = QCheckBox("SQL 注入（报错 / 布尔）")
        self.sqli_check.setChecked(True)
        self.xss_check = QCheckBox("反射型 XSS")
        self.xss_check.setChecked(True)
        row.addWidget(self.sqli_check)
        row.addWidget(self.xss_check)
        row.addStretch(1)
        card.body.addLayout(row)
        note = label(
            "对爬虫发现的带参 URL 与 GET 表单逐个参数测试；默认不提交 POST 表单，"
            "避免登录、写入等副作用。",
            "TinyMuted",
        )
        note.setWordWrap(True)
        card.body.addWidget(note)
        self.post_check = QCheckBox("允许测试 POST 表单（可能产生副作用，需谨慎）")
        self.post_check.setStyleSheet("font-size:11px;")
        card.body.addWidget(self.post_check)
        return card

    def _vision_card(self) -> Card:
        card, self.screenshot_switch, body = self._card(
            "截图与图像识别",
            "无头 Edge / Chrome 取证，识别登录框与错误页，并保存本地截图。",
            "启用",
        )
        row = QHBoxLayout()
        row.setSpacing(10)
        browser = find_browser()
        self.browser_pill = Pill(
            "BROWSER READY" if browser else "FALLBACK RENDER",
            "accent" if browser else "warn",
        )
        row.addWidget(self.browser_pill)
        row.addStretch(1)
        row.addWidget(label("最多截图", "FilterLabel"))
        self.shots_spin = QSpinBox()
        self.shots_spin.setRange(1, 8)
        self.shots_spin.setValue(4)
        self.shots_spin.setSuffix(" 张")
        row.addWidget(self.shots_spin)
        body.addLayout(row)
        note = label(
            "若未安装浏览器或渲染超时，会生成明确标注的页面结构降级图；"
            "图像特征仍会与 HTTP 状态、表单信息联合判断。",
            "TinyMuted",
        )
        note.setWordWrap(True)
        body.addWidget(note)
        self.screenshot_switch.toggled.connect(
            lambda on: self.shots_spin.setEnabled(on)
        )
        return card

    def _advanced_card(self) -> Card:
        card = Card()
        header = QHBoxLayout()
        header.addWidget(label("执行参数", "CardTitle"))
        header.addStretch(1)
        header.addWidget(Pill("ADVANCED"))
        card.body.addLayout(header)
        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(8)
        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(2, 30)
        self.timeout_spin.setValue(8)
        self.timeout_spin.setSuffix(" s")
        self.threads_spin = QSpinBox()
        self.threads_spin.setRange(4, 128)
        self.threads_spin.setValue(48)
        self.budget_spin = QSpinBox()
        self.budget_spin.setRange(100, 5000)
        self.budget_spin.setSingleStep(100)
        self.budget_spin.setValue(1200)
        self.budget_spin.setSuffix(" 请求")
        for index, (text, widget) in enumerate(
            (
                ("HTTP 超时", self.timeout_spin),
                ("并发线程", self.threads_spin),
                ("单目标请求上限", self.budget_spin),
            )
        ):
            grid.addWidget(label(text, "FilterLabel"), 0, index)
            grid.addWidget(widget, 1, index)
            grid.setColumnStretch(index, 1)
        card.body.addLayout(grid)
        divider_row = QHBoxLayout()
        self.auto_report = QCheckBox("扫描完成后自动导出报告")
        self.report_format = QComboBox()
        self.report_format.addItem("Markdown", "md")
        self.report_format.addItem("TXT", "txt")
        self.report_format.setFixedWidth(120)
        divider_row.addWidget(self.auto_report)
        divider_row.addWidget(self.report_format)
        divider_row.addStretch(1)
        card.body.addLayout(divider_row)
        model = RiskModel.instance().info
        body_note = label(
            f"风险模型：{model['name']} · {model['samples']} 条合成样本 · "
            f"训练准确率 {model['train_accuracy']:.1%}。仅用于排序，需人工复核。",
            "TinyMuted",
        )
        body_note.setWordWrap(True)
        card.body.addWidget(body_note)
        return card

    def _build_live_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(8, 0, 0, 0)
        layout.setSpacing(12)

        progress_card = Card()
        progress_card.body.setContentsMargins(18, 14, 18, 12)
        progress_card.body.setSpacing(8)
        header = QHBoxLayout()
        header.addWidget(label("实时进度", "CardTitle"))
        header.addStretch(1)
        self.run_pill = Pill("IDLE")
        header.addWidget(self.run_pill)
        progress_card.body.addLayout(header)
        percent_row = QHBoxLayout()
        percent_row.setSpacing(2)
        self.percent_label = label("0", "BigPercent")
        suffix = label("%", "PercentSuffix")
        suffix.setContentsMargins(0, 0, 0, 8)
        percent_row.addWidget(self.percent_label)
        percent_row.addWidget(suffix, 0, Qt.AlignBottom)
        percent_row.addStretch(1)
        self.run_status = label("等待开始", "Muted")
        self.run_status.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        percent_row.addWidget(self.run_status)
        progress_card.body.addLayout(percent_row)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(8)
        progress_card.body.addWidget(self.progress_bar)
        metrics = QHBoxLayout()
        self.requests_metric = MiniMetric("请求", "0")
        self.findings_metric = MiniMetric("发现", "0")
        self.elapsed_metric = MiniMetric("耗时", "0s")
        for metric in (self.requests_metric, self.findings_metric, self.elapsed_metric):
            metrics.addWidget(metric, 1)
        progress_card.body.addLayout(metrics)
        self.current_target = label("尚未选择目标", "TinyMuted")
        self.current_target.setWordWrap(True)
        self.current_target.setMaximumHeight(32)
        progress_card.body.addWidget(self.current_target)
        layout.addWidget(progress_card)

        stage_card = Card(soft=True)
        stage_card.body.setContentsMargins(18, 12, 18, 12)
        stage_card.body.setSpacing(10)
        stage_card.setMinimumHeight(255)
        stage_header = QHBoxLayout()
        stage_header.addWidget(label("执行阶段", "CardTitle"))
        stage_header.addStretch(1)
        stage_header.addWidget(Pill("7 STAGES"))
        stage_card.body.addLayout(stage_header)
        self.stages = StageList(STAGE_ROWS)
        stage_card.body.addWidget(self.stages)
        layout.addWidget(stage_card)

        log_card = Card()
        log_card.body.setContentsMargins(18, 12, 18, 12)
        log_card.body.setSpacing(8)
        log_card.setMinimumHeight(178)
        log_header = QHBoxLayout()
        log_header.addWidget(label("实时日志", "CardTitle"))
        log_header.addStretch(1)
        clear = QPushButton("清空")
        clear.setObjectName("LinkButton")
        clear.clicked.connect(lambda: self.log_console.clear())
        log_header.addWidget(clear)
        log_card.body.addLayout(log_header)
        self.log_console = LogConsole()
        self.log_console.setMinimumHeight(118)
        log_card.body.addWidget(self.log_console, 1)
        layout.addWidget(log_card, 1)
        return panel

    # ------------------------------------------------------------------
    # Data / options
    # ------------------------------------------------------------------
    def set_targets(self, targets: list[Target]) -> None:
        checked = set()
        preserve_selection = self._targets_initialized
        previous_ids = set(self._known_target_ids)
        if preserve_selection:
            for index in range(self.target_list.count()):
                item = self.target_list.item(index)
                if item.checkState() == Qt.Checked:
                    checked.add(str(item.data(Qt.UserRole)))
        self._targets_initialized = True
        self._updating_targets = True
        self.targets = list(targets)
        self.target_list.clear()
        for target in self.targets:
            item = QListWidgetItem(f"{target.url}    ·    {target.type_label}")
            item.setData(Qt.UserRole, target.id)
            item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
            if preserve_selection and target.id in previous_ids:
                item.setCheckState(Qt.Checked if target.id in checked else Qt.Unchecked)
            else:
                item.setCheckState(Qt.Checked)
            item.setToolTip(f"主机 {target.host} · 端口 {target.port}")
            self.target_list.addItem(item)
        self._updating_targets = False
        self._known_target_ids = {target.id for target in self.targets}
        self.no_targets_box.setVisible(not self.targets)
        self.target_list.setVisible(bool(self.targets))
        self.start_button.setEnabled(bool(self.targets) and not self.running)
        self._target_selection_changed()

    def _target_selection_changed(self, *_args) -> None:
        if self._updating_targets:
            return
        selected = self.selected_targets()
        self.target_count_label.setText(
            f"{len(selected)} / {len(self.targets)} 个已选"
        )
        if not self.running:
            self.start_button.setEnabled(bool(selected))

    def selected_targets(self) -> list[Target]:
        ids = set()
        for index in range(self.target_list.count()):
            item = self.target_list.item(index)
            if item.checkState() == Qt.Checked:
                ids.add(str(item.data(Qt.UserRole)))
        return [target for target in self.targets if target.id in ids]

    def _check_all(self, checked: bool) -> None:
        self._updating_targets = True
        state = Qt.Checked if checked else Qt.Unchecked
        for index in range(self.target_list.count()):
            self.target_list.item(index).setCheckState(state)
        self._updating_targets = False
        self._target_selection_changed()

    def _refresh_port_hint(self, *_args) -> None:
        mode = self.port_preset.currentData()
        self.custom_ports.setVisible(mode == "custom")
        try:
            count = len(ports_for_preset(mode, self.custom_ports.text()))
        except (TargetValidationError, ValueError):
            count = 0
        self.port_hint.setText(f"{count} 个端口" if count else "待填写")
        self.custom_ports.setEnabled(self.port_switch.isChecked() and mode == "custom")
        self.port_preset.setEnabled(self.port_switch.isChecked())

    def _toggle_crawl(self, enabled: bool) -> None:
        self.depth_spin.setEnabled(enabled)
        self.pages_spin.setEnabled(enabled)

    def build_options(self) -> ScanOptions:
        mode = self.port_preset.currentData()
        if mode == "custom":
            # Validate before starting so users see the exact parser message.
            ports_for_preset(mode, self.custom_ports.text())
        return ScanOptions(
            scan_ports=self.port_switch.isChecked(),
            port_preset=str(mode),
            custom_ports=self.custom_ports.text().strip(),
            crawl=self.crawl_switch.isChecked(),
            crawl_depth=self.depth_spin.value(),
            max_pages=self.pages_spin.value(),
            dir_brute=self.dir_switch.isChecked(),
            sqli=self.sqli_check.isChecked(),
            xss=self.xss_check.isChecked(),
            screenshots=self.screenshot_switch.isChecked(),
            max_screenshots=self.shots_spin.value(),
            allow_post_forms=self.post_check.isChecked(),
            timeout=self.timeout_spin.value(),
            threads=self.threads_spin.value(),
            max_requests=self.budget_spin.value(),
            auto_report=self.auto_report.isChecked(),
            report_format=str(self.report_format.currentData()),
        )

    # ------------------------------------------------------------------
    # Run state and events
    # ------------------------------------------------------------------
    def _start_clicked(self) -> None:
        if self.running:
            return
        targets = self.selected_targets()
        if not targets:
            self.toast.emit("请至少选择一个扫描目标", "warning")
            return
        if not self.auth_check.isChecked():
            self.toast.emit("请先确认已获得目标所有者的明确授权", "warning")
            self.auth_check.setFocus()
            return
        try:
            options = self.build_options()
        except (TargetValidationError, ValueError) as exc:
            self.toast.emit(str(exc), "error")
            return
        self.prepare_scan(len(targets))
        self.scan_requested.emit(options, targets)

    def _cancel_clicked(self) -> None:
        if not self.running:
            return
        if ask_confirm(
            self,
            "停止扫描",
            "确定停止当前扫描吗？",
            "已完成目标的发现会保留并写入报告；正在进行的请求会被中断。",
            confirm_text="停止",
        ):
            self.cancel_button.setEnabled(False)
            self.run_status.setText("正在停止…")
            self.cancel_requested.emit()

    def prepare_scan(self, target_count: int) -> None:
        self.running = True
        self._started_at = time.monotonic()
        self._elapsed_timer.start()
        self.stages.reset()
        self.percent_label.setText("0")
        self.progress_bar.setValue(0)
        self.requests_metric.value.setText("0")
        self.findings_metric.value.setText("0")
        self.elapsed_metric.value.setText("0s")
        self.run_status.setText("● 正在运行")
        self.run_status.setStyleSheet(f"color:{COLORS['accent']};font-size:11px;")
        self.run_pill.setObjectName("PillAccent")
        self.run_pill.setText("RUNNING")
        self.run_pill.style().unpolish(self.run_pill)
        self.run_pill.style().polish(self.run_pill)
        self.start_button.setEnabled(False)
        self.cancel_button.setVisible(True)
        self.cancel_button.setEnabled(True)
        self.auth_check.setEnabled(False)
        self.current_target.setText(f"扫描 {target_count} 个目标…")
        self.log_console.clear()
        self._log(f"授权已确认，准备扫描 {target_count} 个目标。", "system")
        self._log("安全引擎启动，所有结果仅保存在本机。", "success")

    def set_finished(self, success: bool = True, message: str = "") -> None:
        self.running = False
        self._elapsed_timer.stop()
        self._tick_elapsed()
        self.cancel_button.setVisible(False)
        self.cancel_button.setEnabled(True)
        self.start_button.setEnabled(bool(self.selected_targets()))
        self.auth_check.setEnabled(True)
        self.run_status.setText("● 已完成" if success else "● 已停止")
        self.run_status.setStyleSheet(
            f"color:{COLORS['accent'] if success else COLORS['medium']};font-size:11px;"
        )
        self.run_pill.setObjectName("PillAccent" if success else "PillWarn")
        self.run_pill.setText("COMPLETED" if success else "CANCELLED")
        self.run_pill.style().unpolish(self.run_pill)
        self.run_pill.style().polish(self.run_pill)
        if success:
            self.percent_label.setText("100")
            self.progress_bar.setValue(100)
        if message:
            self._log(message, "success" if success else "warn")

    def _tick_elapsed(self) -> None:
        if self._started_at <= 0:
            return
        elapsed = int(time.monotonic() - self._started_at)
        self.elapsed_metric.value.setText(
            f"{elapsed}s" if elapsed < 60 else f"{elapsed // 60}m{elapsed % 60:02d}s"
        )

    def handle_event(self, kind: str, data: dict[str, Any]) -> None:
        if kind == "scan_start":
            self.current_target.setText(f"共 {data.get('target_count', 0)} 个目标")
            self._log(
                f"扫描会话 {data.get('session_id', '')[:18]} 已创建。", "system"
            )
        elif kind == "target_start":
            target = data.get("target") or {}
            self.current_target.setText(
                f"[{data.get('index')}/{data.get('total')}] {target.get('url', '')}"
            )
            self._log(f"开始目标 {target.get('url', '')}", "system")
        elif kind == "stage":
            stage = data.get("stage", "")
            status = data.get("status", "pending")
            message = data.get("message", "")
            self.stages.set_stage(str(stage), str(status), str(message))
            overall = data.get("progress")
            if isinstance(overall, (int, float)):
                self._set_progress(float(overall))
        elif kind == "progress":
            value = data.get("progress")
            if isinstance(value, (int, float)):
                self._set_progress(float(value))
            if "requests" in data:
                self.requests_metric.value.setText(str(data["requests"]))
            if "findings" in data:
                self.findings_metric.value.setText(str(data["findings"]))
        elif kind == "log":
            self._log(
                str(data.get("message", "")),
                str(data.get("level", "info")),
                str(data.get("target", "")),
            )
        elif kind == "finding":
            finding = data.get("finding") or {}
            self.findings_metric.value.setText(str(int(self.findings_metric.value.text() or 0) + 1))
            self._log(
                f"[{finding.get('risk_level', '')}] {finding.get('title', '')}",
                "success" if finding.get("risk_level") == "high" else "info",
            )
        elif kind == "target_done":
            summary = data.get("summary") or {}
            target = data.get("target") or {}
            self._log(
                f"目标完成：{target.get('url', '')} · "
                f"{summary.get('findings', 0)} 项发现",
                "success",
            )
        elif kind == "error":
            self._log(str(data.get("message", "扫描异常")), "error")

    def _set_progress(self, value: float) -> None:
        value = max(0.0, min(100.0, value))
        self.progress_bar.setValue(int(round(value)))
        self.percent_label.setText(f"{int(round(value))}")
        if self.running:
            self.run_status.setText("● 正在运行")

    def _log(self, message: str, level: str = "info", target: str = "") -> None:
        if message:
            self.log_console.append_line(message, level, target)

    def _write_welcome(self) -> None:
        self._log("VulnLite 安全引擎就绪。", "system")
        self._log("仅对已获授权的目标执行扫描；Payload 均为只读探测。", "info")
        self._log("选择目标并确认授权后，点击“开始扫描”。", "info")
