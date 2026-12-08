"""Read-only asset explorer: ports, paths, pages and visual evidence."""

from __future__ import annotations

from pathlib import Path

from PyQt5.QtCore import QSize, Qt, QUrl
from PyQt5.QtGui import QColor, QDesktopServices, QIcon, QPixmap
from PyQt5.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..models import CATEGORY_LABELS, RISK_LABELS, ScanBundle, ScanResult
from .icons import icon
from .theme import COLORS
from .widgets import Pill, RiskBadge, configure_table, divider, label


class AssetDialog(QDialog):
    def __init__(self, bundle: ScanBundle, parent: QWidget | None = None):
        super().__init__(parent)
        self.bundle = bundle
        self.setWindowTitle("资产与证据 · VulnLite")
        self.setModal(True)
        self.resize(1180, 760)
        self.setMinimumSize(960, 620)
        self.results = bundle.results
        self._build()
        self._refresh()

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 18)
        layout.setSpacing(12)
        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(3)
        title = label("资产与证据", "SectionTitle")
        title.setStyleSheet("font-size:20px;")
        title_box.addWidget(title)
        title_box.addWidget(
            label("端口、目录、爬取页面与截图取证均来自本次扫描。", "Muted")
        )
        header.addLayout(title_box)
        header.addStretch(1)
        header.addWidget(label("目标", "TinyMuted"))
        self.target_combo = QComboBox()
        self.target_combo.setMinimumWidth(330)
        for result in self.results:
            self.target_combo.addItem(result.target.url, result.scan_id)
        self.target_combo.currentIndexChanged.connect(self._refresh)
        header.addWidget(self.target_combo)
        self.risk_badge = RiskBadge("info")
        header.addWidget(self.risk_badge)
        layout.addLayout(header)
        layout.addWidget(divider())
        self.summary = label("", "TinyMuted")
        layout.addWidget(self.summary)

        self.tabs = QTabWidget()
        self.ports_table = self._table(
            ["端口", "状态", "服务", "延迟", "Banner / 指纹"]
        )
        self.dir_table = self._table(
            ["路径", "状态码", "长度", "分类", "标题 / 跳转"]
        )
        self.pages_table = self._table(
            ["页面", "HTTP", "标题", "表单", "密码框", "服务器"]
        )
        self.shots = QListWidget()
        self.shots.setViewMode(QListWidget.IconMode)
        self.shots.setIconSize(QSize(300, 188))
        self.shots.setGridSize(QSize(330, 246))
        self.shots.setResizeMode(QListWidget.Adjust)
        self.shots.setMovement(QListWidget.Static)
        self.shots.setWordWrap(True)
        self.shots.setSpacing(8)
        self.shots.itemDoubleClicked.connect(self._open_shot)
        self.tabs.addTab(self.ports_table, "开放端口")
        self.tabs.addTab(self.dir_table, "全部路径")
        self.tabs.addTab(self.pages_table, "爬虫页面")
        self.tabs.addTab(self.shots, "截图取证")
        # Directory brute-force now returns every tested path; make this the
        # default view so the full list is immediately visible.
        self.tabs.setCurrentIndex(1)
        layout.addWidget(self.tabs, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.button(QDialogButtonBox.Close).setText("关闭")
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    @staticmethod
    def _table(headers: list[str]) -> QTableWidget:
        table = QTableWidget()
        configure_table(table, headers)
        table.setSelectionMode(QTableWidget.SingleSelection)
        return table

    def _refresh(self, *_args) -> None:
        if not self.results:
            return
        index = max(0, min(self.target_combo.currentIndex(), len(self.results) - 1))
        result = self.results[index]
        self.risk_badge.set_risk(result.risk_level)
        directory_engine = result.metadata.get("directory_engine", "未执行")
        directory_found = result.metadata.get(
            "directory_found", len(result.directories)
        )
        self.summary.setText(
            f"HTTP 请求 {result.request_count} · 开放端口 {result.open_ports} · "
            f"目录有效 {directory_found}/{len(result.directories)}"
            f"（{directory_engine}） · 页面 {len(result.pages)} · "
            f"截图 {len(result.screenshots)} · "
            f"风险评分 {result.risk_score * 100:.0f}/100"
        )
        self._fill_ports(result)
        self._fill_dirs(result)
        self._fill_pages(result)
        self._fill_shots(result)
        self.tabs.setTabText(0, f"开放端口 ({len(result.ports)})")
        self.tabs.setTabText(1, f"全部路径 ({len(result.directories)})")
        self.tabs.setTabText(2, f"爬虫页面 ({len(result.pages)})")
        self.tabs.setTabText(3, f"截图取证 ({len(result.screenshots)})")

    def _fill_ports(self, result: ScanResult) -> None:
        self.ports_table.setRowCount(len(result.ports))
        for row, port in enumerate(result.ports):
            values = [
                str(port.port),
                port.state,
                port.service,
                f"{port.latency_ms} ms",
                port.banner or "—",
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setForeground(
                    QColor(COLORS["accent"] if column == 1 else COLORS["muted"])
                )
                if column in (0, 3):
                    item.setTextAlignment(Qt.AlignCenter)
                self.ports_table.setItem(row, column, item)
        header = self.ports_table.horizontalHeader()
        for column in (0, 1, 2, 3):
            header.setSectionResizeMode(column, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.Stretch)

    def _fill_dirs(self, result: ScanResult) -> None:
        self.dir_table.setRowCount(len(result.directories))
        for row, entry in enumerate(result.directories):
            values = [
                entry.path,
                str(entry.status),
                f"{entry.length:,}",
                entry.category,
                entry.title or entry.redirect or entry.note or "—",
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                color = COLORS["muted"]
                if column == 1:
                    if entry.status == 404 or entry.note.startswith("疑似 soft-404"):
                        color = COLORS["faint"]
                    elif (
                        entry.status == 200
                        and entry.category in ("敏感文件", "备份文件")
                    ):
                        color = COLORS["high"]
                    elif entry.status in (401, 403):
                        color = COLORS["medium"]
                    else:
                        color = COLORS["accent"]
                    item.setTextAlignment(Qt.AlignCenter)
                if entry.status == 404:
                    item.setForeground(QColor(COLORS["faint"]))
                else:
                    item.setForeground(QColor(color))
                self.dir_table.setItem(row, column, item)
        header = self.dir_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        for column in (1, 2, 3):
            header.setSectionResizeMode(column, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.Stretch)

    def _fill_pages(self, result: ScanResult) -> None:
        self.pages_table.setRowCount(len(result.pages))
        for row, page in enumerate(result.pages):
            values = [
                page.url,
                str(page.status),
                page.title or "—",
                str(len(page.forms)),
                "是" if page.has_password else "—",
                page.server or "—",
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                color = COLORS["muted"]
                if column == 1:
                    color = COLORS["accent"] if page.status < 400 else COLORS["high"]
                    item.setTextAlignment(Qt.AlignCenter)
                if column == 4 and page.has_password:
                    color = COLORS["medium"]
                item.setForeground(QColor(color))
                self.pages_table.setItem(row, column, item)
        header = self.pages_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        for column in (1, 3, 4):
            header.setSectionResizeMode(column, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.Interactive)
        self.pages_table.setColumnWidth(2, 220)

    def _fill_shots(self, result: ScanResult) -> None:
        self.shots.clear()
        for shot in result.screenshots:
            path = Path(shot.annotated_path or shot.image_path)
            if not path.is_file():
                continue
            pixmap = QPixmap(str(path))
            if pixmap.isNull():
                continue
            icon_pixmap = pixmap.scaled(
                300, 188, Qt.KeepAspectRatio, Qt.SmoothTransformation
            )
            item = QListWidgetItem(
                QIcon(icon_pixmap),
                f"{shot.label_text} · {shot.confidence:.0%}\n"
                f"{shot.title or shot.page_url}\n"
                f"{'降级渲染' if shot.fallback else '浏览器截图'}",
            )
            item.setData(Qt.UserRole, str(path))
            item.setToolTip("；".join(shot.reasons))
            self.shots.addItem(item)

    def _open_shot(self, item: QListWidgetItem) -> None:
        path = item.data(Qt.UserRole)
        if path:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))
