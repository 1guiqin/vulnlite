"""Main window: sidebar navigation, page orchestration and scan lifecycle."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt5.QtCore import QByteArray, QSize, Qt, QUrl
from PyQt5.QtGui import QDesktopServices
from PyQt5.QtWidgets import (
    QButtonGroup,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from ..config import APP_VERSION, AppPaths
from ..models import ScanOptions, ScanBundle, Target, short_id
from ..report import ReportExporter, suggested_filename
from ..storage import ScanHistory, SettingsStore
from .dialogs import AboutDialog, ask_confirm
from .icons import app_icon, dot, icon, logo_pixmap
from .pages.overview import OverviewPage
from .pages.reports import ReportsPage
from .pages.results import ResultsPage
from .pages.scan import ScanPage
from .pages.targets import TargetsPage
from .theme import COLORS
from .widgets import Pill, Toast
from .worker import ScanWorker


PAGE_META = {
    "overview": ("总览", "扫描态势、流水线与最近活动"),
    "targets": ("目标管理", "维护授权范围内的 IP、域名与 URL"),
    "scan": ("扫描中心", "编排并执行自动化漏洞扫描"),
    "results": ("结果分析", "证据、截图与风险优先级"),
    "reports": ("报告中心", "导出交付物与载入历史"),
}


class MainWindow(QMainWindow):
    def __init__(self, paths: AppPaths):
        super().__init__()
        self.paths = paths.ensure()
        self.settings_store = SettingsStore(self.paths)
        self.settings = self.settings_store.load()
        self.history_store = ScanHistory(self.paths)
        self.bundle: ScanBundle | None = None
        self.worker: ScanWorker | None = None
        self.last_report_path: Path | None = None
        self._current_page = "overview"
        self._build_window()
        self._build_ui()
        self._connect_pages()
        self._load_initial()
        self._restore_geometry()

    # ------------------------------------------------------------------
    # Window and shell
    # ------------------------------------------------------------------
    def _build_window(self) -> None:
        self.setWindowTitle("VulnLite · 轻量级自动化漏洞扫描器")
        self.setWindowIcon(app_icon())
        self.setMinimumSize(1160, 760)
        self.resize(1440, 920)
        self.setStyleSheet("")

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("AppRoot")
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        root_layout.addWidget(self._build_sidebar())
        main = QWidget()
        main_layout = QVBoxLayout(main)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        main_layout.addWidget(self._build_topbar())
        self.pages = QStackedWidget()
        self.page_overview = OverviewPage()
        self.page_targets = TargetsPage(self.paths)
        self.page_scan = ScanPage()
        self.page_results = ResultsPage()
        self.page_reports = ReportsPage(self.paths)
        for page in (
            self.page_overview,
            self.page_targets,
            self.page_scan,
            self.page_results,
            self.page_reports,
        ):
            self.pages.addWidget(page)
        main_layout.addWidget(self.pages, 1)
        root_layout.addWidget(main, 1)
        self.setCentralWidget(root)
        self._build_statusbar()
        self.toast = Toast(self)

    def _build_sidebar(self) -> QWidget:
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(224)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(16, 22, 16, 16)
        layout.setSpacing(6)
        brand = QHBoxLayout()
        brand.setSpacing(11)
        logo = QLabel()
        logo.setPixmap(logo_pixmap(42))
        logo.setFixedSize(42, 42)
        brand.addWidget(logo)
        brand_text = QVBoxLayout()
        brand_text.setSpacing(1)
        name = QLabel("VULNLITE")
        name.setObjectName("BrandName")
        brand_text.addWidget(name)
        sub = QLabel("AUTOMATED SECURITY")
        sub.setObjectName("BrandSub")
        brand_text.addWidget(sub)
        brand.addLayout(brand_text)
        brand.addStretch(1)
        layout.addLayout(brand)
        layout.addSpacing(20)

        group_label = QLabel("工作台")
        group_label.setObjectName("NavGroup")
        layout.addWidget(group_label)
        self.button_group = QButtonGroup(self)
        self.button_group.setExclusive(True)
        self.nav_buttons: dict[str, QPushButton] = {}
        nav_items = [
            ("overview", "总览", "overview"),
            ("targets", "目标管理", "target"),
            ("scan", "扫描中心", "scan"),
            ("results", "结果分析", "results"),
            ("reports", "报告中心", "report"),
        ]
        for key, text, icon_name in nav_items:
            button = QPushButton(text)
            button.setObjectName("NavButton")
            button.setCheckable(True)
            button.setCursor(Qt.PointingHandCursor)
            button.setIcon(icon(icon_name, COLORS["muted"], 18))
            button.setIconSize(QSize(18, 18))
            button.setMinimumHeight(40)
            button.clicked.connect(lambda _=False, page_key=key: self.navigate(page_key))
            self.button_group.addButton(button)
            self.nav_buttons[key] = button
            layout.addWidget(button)
        layout.addSpacing(12)
        exec_label = QLabel("交付")
        exec_label.setObjectName("NavGroup")
        layout.addWidget(exec_label)
        quick = QPushButton("快速扫描")
        quick.setObjectName("NavButton")
        quick.setCursor(Qt.PointingHandCursor)
        quick.setIcon(icon("zap", COLORS["muted"], 18))
        quick.setIconSize(QSize(18, 18))
        quick.clicked.connect(self.quick_scan)
        layout.addWidget(quick)
        layout.addStretch(1)

        notice = QFrame()
        notice.setObjectName("SideNotice")
        notice_layout = QVBoxLayout(notice)
        notice_layout.setContentsMargins(12, 11, 12, 11)
        notice_layout.setSpacing(5)
        notice_head = QHBoxLayout()
        notice_head.setSpacing(6)
        lock = QLabel()
        lock.setPixmap(icon("lock", COLORS["medium"], 14).pixmap(14, 14))
        notice_head.addWidget(lock)
        title = QLabel("授权范围内测试")
        title.setObjectName("SideNoticeTitle")
        notice_head.addWidget(title)
        notice_head.addStretch(1)
        notice_layout.addLayout(notice_head)
        note = QLabel("只读探测 · 本地分析\n不展开子域或相邻 IP")
        note.setObjectName("SideNoticeText")
        note.setWordWrap(True)
        notice_layout.addWidget(note)
        layout.addWidget(notice)
        layout.addSpacing(5)

        bottom = QHBoxLayout()
        bottom.setSpacing(2)
        settings = QPushButton()
        settings.setObjectName("IconOnly")
        settings.setIcon(icon("settings", COLORS["faint"], 16))
        settings.setToolTip("打开设置 / 关于")
        settings.setCursor(Qt.PointingHandCursor)
        settings.clicked.connect(self._open_settings_menu)
        about = QPushButton()
        about.setObjectName("IconOnly")
        about.setIcon(icon("info", COLORS["faint"], 16))
        about.setToolTip("关于 VulnLite")
        about.setCursor(Qt.PointingHandCursor)
        about.clicked.connect(self._open_about)
        bottom.addWidget(settings)
        bottom.addWidget(about)
        bottom.addStretch(1)
        version = QLabel(f"v{APP_VERSION}")
        version.setObjectName("VersionLabel")
        bottom.addWidget(version)
        layout.addLayout(bottom)
        return sidebar

    def _build_topbar(self) -> QWidget:
        bar = QWidget()
        bar.setObjectName("TopBar")
        bar.setFixedHeight(82)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(30, 0, 26, 0)
        layout.setSpacing(12)
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        self.top_title = QLabel("总览")
        self.top_title.setObjectName("TopTitle")
        self.top_subtitle = QLabel("扫描态势、流水线与最近活动")
        self.top_subtitle.setObjectName("TopSubtitle")
        title_box.addWidget(self.top_title)
        title_box.addWidget(self.top_subtitle)
        layout.addLayout(title_box)
        layout.addStretch(1)
        self.engine_pill = Pill("本地引擎 · 就绪", "accent")
        layout.addWidget(self.engine_pill)
        divider = QFrame()
        divider.setObjectName("TopDivider")
        divider.setFixedSize(1, 26)
        layout.addWidget(divider)
        self.quick_button = QPushButton("快速扫描")
        self.quick_button.setObjectName("Primary")
        self.quick_button.setIcon(icon("play", "#04241b", 14))
        self.quick_button.setCursor(Qt.PointingHandCursor)
        self.quick_button.clicked.connect(self.quick_scan)
        layout.addWidget(self.quick_button)
        return bar

    def _build_statusbar(self) -> None:
        status = QStatusBar()
        status.setSizeGripEnabled(False)
        self.setStatusBar(status)
        dot_label = QLabel()
        dot_label.setPixmap(dot(COLORS["accent"], 7))
        dot_label.setContentsMargins(8, 0, 5, 0)
        status.addWidget(dot_label)
        self.status_engine = QLabel("本地引擎就绪")
        self.status_engine.setStyleSheet("color:#6f8aa5;font-size:10px;")
        status.addWidget(self.status_engine)
        self.status_path = QLabel(f"数据目录 · {self.paths.root}")
        self.status_path.setStyleSheet("color:#405871;font-size:10px;")
        self.status_path.setToolTip(str(self.paths.root))
        status.addWidget(self.status_path, 1)
        version = QLabel(f"VulnLite v{APP_VERSION} · 仅限授权测试")
        version.setStyleSheet("color:#405871;font-size:10px;")
        status.addPermanentWidget(version)

    # ------------------------------------------------------------------
    # Wiring
    # ------------------------------------------------------------------
    def _connect_pages(self) -> None:
        self.page_targets.targets_changed.connect(self._targets_changed)
        self.page_targets.toast.connect(self.show_toast)
        self.page_scan.scan_requested.connect(self._start_scan)
        self.page_scan.cancel_requested.connect(self._cancel_scan)
        self.page_scan.targets_requested.connect(lambda: self.navigate("targets"))
        self.page_scan.toast.connect(self.show_toast)
        self.page_overview.scan_requested.connect(self.quick_scan)
        self.page_overview.targets_requested.connect(lambda: self.navigate("targets"))
        self.page_overview.results_requested.connect(lambda: self.navigate("results"))
        self.page_overview.history_requested.connect(self._load_history)
        self.page_results.export_requested.connect(lambda: self.export_report("md"))
        self.page_results.scan_requested.connect(lambda: self.navigate("scan"))
        self.page_results.toast.connect(self.show_toast)
        self.page_reports.export_requested.connect(self.export_report)
        self.page_reports.load_history.connect(self._load_history)
        self.page_reports.open_reports_dir.connect(self._open_reports_dir)
        self.page_reports.new_scan.connect(lambda: self.navigate("scan"))

    def _load_initial(self) -> None:
        targets = self.page_targets.targets
        history = self.history_store.list()
        if history:
            latest = self.history_store.load(str(history[0].get("bundle_id", "")))
            if latest:
                self.bundle = latest
        self._refresh_views(targets, history)
        self.navigate("overview")

    def _refresh_views(
        self, targets: list[Target] | None = None, history: list[dict[str, Any]] | None = None
    ) -> None:
        targets = targets if targets is not None else self.page_targets.targets
        history = history if history is not None else self.history_store.list()
        self.page_scan.set_targets(targets)
        self.page_overview.update_data(self.bundle, targets, history)
        self.page_results.set_bundle(self.bundle)
        self.page_reports.set_data(self.bundle, history)

    def _targets_changed(self) -> None:
        history = self.history_store.list()
        self._refresh_views(self.page_targets.targets, history)

    # ------------------------------------------------------------------
    # Navigation
    # ------------------------------------------------------------------
    def navigate(self, page_key: str) -> None:
        if page_key not in PAGE_META:
            return
        indexes = {
            "overview": 0,
            "targets": 1,
            "scan": 2,
            "results": 3,
            "reports": 4,
        }
        self.pages.setCurrentIndex(indexes[page_key])
        self._current_page = page_key
        for key, button in self.nav_buttons.items():
            active = key == page_key
            button.setChecked(active)
            button.setIcon(
                icon(
                    "overview" if key == "overview" else
                    "target" if key == "targets" else
                    "scan" if key == "scan" else
                    "results" if key == "results" else "report",
                    COLORS["accent"] if active else COLORS["muted"],
                    18,
                )
            )
        title, subtitle = PAGE_META[page_key]
        self.top_title.setText(title)
        self.top_subtitle.setText(subtitle)
        if page_key == "reports":
            self.page_reports.set_data(self.bundle, self.history_store.list())

    def quick_scan(self) -> None:
        if not self.page_targets.targets:
            self.navigate("targets")
            self.show_toast("请先添加一个授权扫描目标", "warning")
            return
        self.navigate("scan")

    # ------------------------------------------------------------------
    # Scan lifecycle
    # ------------------------------------------------------------------
    def _start_scan(self, options: ScanOptions, targets: list[Target]) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.show_toast("已有扫描任务正在运行", "warning")
            return
        self.navigate("scan")
        self.worker = ScanWorker(options, targets, self.paths, self)
        self.worker.scan_event.connect(self._on_scan_event)
        self.worker.completed.connect(self._on_scan_completed)
        self.worker.failed.connect(self._on_scan_failed)
        self.worker.finished.connect(self._on_worker_finished)
        self.worker.finished.connect(self.worker.deleteLater)
        self.quick_button.setEnabled(False)
        self._set_engine_state(f"扫描中 · {len(targets)} 个目标", scanning=True)
        self.status_engine.setText(f"正在扫描 {len(targets)} 个目标")
        self.worker.start()

    def _on_scan_event(self, kind: str, data: dict[str, Any]) -> None:
        self.page_scan.handle_event(kind, data)
        if kind == "log" and data.get("level") == "error":
            self.status_engine.setText(str(data.get("message", "扫描告警"))[:100])

    def _on_scan_completed(self, bundle: ScanBundle) -> None:
        self.bundle = bundle
        try:
            self.history_store.save(bundle)
        except OSError as exc:
            self.show_toast(f"扫描历史保存失败：{exc}", "error")
        summary = (
            f"扫描完成：{len(bundle.results)} 个目标，"
            f"{bundle.total_findings} 项发现，{bundle.high_count} 项高危"
        )
        self.page_scan.set_finished(True, summary)
        self._set_engine_state("本地引擎 · 就绪", scanning=False)
        self.status_engine.setText("本地引擎就绪")
        self.quick_button.setEnabled(True)
        self._refresh_views(self.page_targets.targets, self.history_store.list())
        self.navigate("results")
        self.show_toast(summary, "success" if bundle.total_findings else "info")
        if bundle.options.get("auto_report"):
            fmt = str(bundle.options.get("report_format", "md"))
            try:
                path = self.paths.reports_dir / suggested_filename(bundle, fmt)
                exported = ReportExporter(bundle).export(path, fmt)
                self.last_report_path = exported
                self.settings["last_report_dir"] = str(exported.parent)
                self.settings_store.save(self.settings)
                self.show_toast(f"报告已自动导出：{exported.name}", "success")
            except Exception as exc:
                self.show_toast(f"自动导出失败：{exc}", "error")

    def _on_scan_failed(self, traceback_text: str) -> None:
        self.page_scan.set_finished(False, "扫描发生异常，请查看日志。")
        self._set_engine_state("引擎异常", scanning=False)
        self.status_engine.setText("最近一次扫描异常")
        self.quick_button.setEnabled(True)
        lines = [line for line in traceback_text.strip().splitlines() if line.strip()]
        message = lines[-1] if lines else "未知异常"
        self.page_scan._log(f"扫描异常：{message}", "error")
        self.show_toast("扫描异常，详细信息已写入日志", "error")

    def _on_worker_finished(self) -> None:
        self.quick_button.setEnabled(True)
        finished_worker = self.sender()
        if finished_worker is self.worker:
            self.worker = None
        if self._current_page != "scan":
            self._set_engine_state("本地引擎 · 就绪", scanning=False)
        # The QThread object is deleted by its finished -> deleteLater connection.

    def _cancel_scan(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.worker.cancel()
            self.status_engine.setText("正在停止扫描…")
            self.page_scan._log("已请求停止，等待当前请求返回…", "warn")

    def _set_engine_state(self, text: str, *, scanning: bool) -> None:
        self.engine_pill.setText(text)
        self.engine_pill.setObjectName("PillWarn" if scanning else "PillAccent")
        self.engine_pill.style().unpolish(self.engine_pill)
        self.engine_pill.style().polish(self.engine_pill)

    # ------------------------------------------------------------------
    # Reports / history
    # ------------------------------------------------------------------
    def export_report(self, fmt: str = "md") -> None:
        if not self.bundle or not self.bundle.results:
            self.show_toast("暂无可导出的扫描结果，请先完成一次扫描", "warning")
            return
        fmt = "txt" if fmt == "txt" else "md"
        last_dir = Path(self.settings.get("last_report_dir") or self.paths.reports_dir)
        last_dir.mkdir(parents=True, exist_ok=True)
        default = last_dir / suggested_filename(self.bundle, fmt)
        filter_text = "Markdown 报告 (*.md)" if fmt == "md" else "文本报告 (*.txt)"
        filename, _ = QFileDialog.getSaveFileName(
            self,
            "导出扫描报告",
            str(default),
            filter_text,
        )
        if not filename:
            return
        try:
            path = ReportExporter(self.bundle).export(filename, fmt)
        except Exception as exc:
            self.show_toast(f"报告导出失败：{exc}", "error")
            return
        self.last_report_path = path
        self.settings["last_report_dir"] = str(path.parent)
        self.settings_store.save(self.settings)
        self.show_toast(f"报告已导出：{path.name}", "success")
        self.page_reports.set_data(self.bundle, self.history_store.list())

    def _load_history(self, bundle_id: str) -> None:
        bundle = self.history_store.load(bundle_id)
        if not bundle:
            self.show_toast("历史记录不存在或已损坏", "error")
            return
        self.bundle = bundle
        self._refresh_views(self.page_targets.targets, self.history_store.list())
        self.navigate("results")
        self.show_toast(
            f"已载入历史扫描 · {len(bundle.results)} 个目标 / "
            f"{bundle.total_findings} 项发现",
            "info",
        )

    def _open_reports_dir(self) -> None:
        self.paths.reports_dir.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.paths.reports_dir)))
        self.show_toast("已打开报告目录", "info")

    # ------------------------------------------------------------------
    # Settings / about / window
    # ------------------------------------------------------------------
    def _open_settings_menu(self) -> None:
        menu = QMenu(self)
        action_reports = menu.addAction(icon("folder", COLORS["muted"], 15), "打开报告目录")
        action_data = menu.addAction(icon("server", COLORS["muted"], 15), "打开数据目录")
        menu.addSeparator()
        action_about = menu.addAction(icon("info", COLORS["muted"], 15), "关于 VulnLite")
        chosen = menu.exec_(self.mapToGlobal(self.rect().bottomLeft()))
        if chosen == action_reports:
            self._open_reports_dir()
        elif chosen == action_data:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.paths.root)))
        elif chosen == action_about:
            self._open_about()

    def _open_about(self) -> None:
        AboutDialog(self.paths, self).exec_()

    def show_toast(self, message: str, kind: str = "info") -> None:
        self.toast.show_message(message, kind)
        self.toast.reposition()

    def _restore_geometry(self) -> None:
        encoded = self.settings.get("window_geometry")
        if encoded:
            try:
                self.restoreGeometry(QByteArray.fromBase64(str(encoded).encode("ascii")))
                return
            except Exception:
                pass
        screen = self.screen()
        if screen is not None:
            area = screen.availableGeometry()
            self.move(
                area.x() + max(0, (area.width() - self.width()) // 2),
                area.y() + max(0, (area.height() - self.height()) // 2),
            )

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        if hasattr(self, "toast"):
            self.toast.reposition()

    def closeEvent(self, event) -> None:  # noqa: N802
        if self.worker is not None and self.worker.isRunning():
            if not ask_confirm(
                self,
                "扫描仍在进行",
                "确定退出 VulnLite 吗？",
                "当前扫描会被停止，已完成目标的发现会保留。",
                confirm_text="停止并退出",
            ):
                event.ignore()
                return
            self.worker.cancel()
            if not self.worker.wait(20_000):
                self.show_toast("扫描仍在停止中，请稍后再次关闭窗口", "warning")
                event.ignore()
                return
        try:
            geometry = bytes(self.saveGeometry().toBase64()).decode("ascii")
            self.settings["window_geometry"] = geometry
            self.settings_store.save(self.settings)
        except OSError:
            pass
        event.accept()
