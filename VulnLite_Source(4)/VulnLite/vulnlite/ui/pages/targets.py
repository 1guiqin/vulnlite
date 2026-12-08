"""Target inventory page: validation, dedupe, persistence and bulk import."""

from __future__ import annotations

from pathlib import Path

from PyQt5.QtCore import QTimer, Qt, pyqtSignal
from PyQt5.QtGui import QColor
from PyQt5.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ...config import AppPaths
from ...models import TARGET_TYPE_LABELS, Target
from ...storage import TargetStore
from ...target_utils import (
    DuplicateTargetError,
    TargetValidationError,
    parse_target,
)
from ..dialogs import BulkTargetDialog, ask_confirm
from ..icons import icon
from ..theme import COLORS
from ..widgets import (
    Card,
    EmptyState,
    Pill,
    ScrollPage,
    SectionHeader,
    configure_table,
    label,
    make_search,
)


class TargetsPage(ScrollPage):
    targets_changed = pyqtSignal()
    toast = pyqtSignal(str, str)

    def __init__(self, paths: AppPaths, parent: QWidget | None = None):
        super().__init__(parent)
        self.paths = paths
        self.store = TargetStore(paths)
        self.targets: list[Target] = self.store.load()
        self._filter = ""
        self._build()
        self.refresh()

    # ------------------------------------------------------------------
    def _build(self) -> None:
        intro = SectionHeader(
            "扫描目标",
            "仅添加你拥有或已获得明确授权的 IP、域名或 URL。目标会保存在本地。",
        )
        self.body.addWidget(intro)

        add_card = Card()
        header = QHBoxLayout()
        header.addWidget(label("添加目标", "CardTitle"))
        header.addStretch(1)
        self.count_pill = Pill("0 TARGETS", "accent")
        header.addWidget(self.count_pill)
        add_card.body.addLayout(header)
        input_row = QHBoxLayout()
        input_row.setSpacing(10)
        self.input = QLineEdit()
        self.input.setObjectName("BigInput")
        self.input.setPlaceholderText(
            "输入 IP、域名或 URL，例如 192.168.1.10、example.com、https://example.com/login"
        )
        self.input.setClearButtonEnabled(True)
        self.input.returnPressed.connect(self.add_from_input)
        self.add_button = QPushButton("添加目标")
        self.add_button.setObjectName("Primary")
        self.add_button.setIcon(icon("plus", "#04241b", 15))
        self.add_button.setCursor(Qt.PointingHandCursor)
        self.add_button.setMinimumWidth(122)
        self.add_button.clicked.connect(self.add_from_input)
        input_row.addWidget(self.input, 1)
        input_row.addWidget(self.add_button)
        add_card.body.addLayout(input_row)
        self.feedback = QLabel("")
        self.feedback.setVisible(False)
        self.feedback.setWordWrap(True)
        add_card.body.addWidget(self.feedback)
        hint_row = QHBoxLayout()
        hint_row.setSpacing(10)
        hint_row.addWidget(label("支持格式", "TinyMuted"))
        for text in ("IPv4 / IPv6", "IDN 域名", "host:port", "http / https URL"):
            hint_row.addWidget(Pill(text))
        hint_row.addStretch(1)
        bulk = QPushButton("批量粘贴")
        bulk.setObjectName("Ghost")
        bulk.setIcon(icon("upload", COLORS["muted"], 14))
        bulk.clicked.connect(self.open_bulk)
        import_btn = QPushButton("导入 TXT")
        import_btn.setObjectName("Ghost")
        import_btn.setIcon(icon("folder", COLORS["muted"], 14))
        import_btn.clicked.connect(self.import_file)
        hint_row.addWidget(bulk)
        hint_row.addWidget(import_btn)
        add_card.body.addLayout(hint_row)
        self.body.addWidget(add_card)

        list_card = Card()
        list_header = SectionHeader(
            "目标清单",
            "重复目标将依据主机、端口与路径自动去重。",
        )
        self.filter_input = make_search("搜索目标…")
        self.filter_input.setFixedWidth(220)
        self.filter_input.textChanged.connect(self._on_filter)
        list_header_layout = list_header.layout()
        list_header_layout.addWidget(self.filter_input)
        list_card.body.addWidget(list_header)
        self.table_stack = QStackedWidget()
        self.table = QTableWidget()
        configure_table(
            self.table,
            ["目标", "类型", "主机", "端口", "添加时间", "状态", ""],
        )
        self.table.setSelectionMode(QTableWidget.ExtendedSelection)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.setColumnWidth(1, 82)
        self.table.setColumnWidth(2, 180)
        self.table.setColumnWidth(3, 62)
        self.table.setColumnWidth(4, 132)
        self.table.setColumnWidth(5, 86)
        self.table.setColumnWidth(6, 52)
        self.table.setMinimumHeight(350)
        self.table.setAlternatingRowColors(True)
        self.empty = EmptyState(
            "还没有扫描目标",
            "先添加一个授权目标，随后即可运行端口探测、爬虫、目录与注入检测。",
            icon_name="target",
            action_text="批量粘贴目标",
        )
        if self.empty.action_button:
            self.empty.action_button.clicked.connect(self.open_bulk)
        self.table_stack.addWidget(self.table)
        self.table_stack.addWidget(self.empty)
        list_card.body.addWidget(self.table_stack)
        actions = QHBoxLayout()
        self.selection_hint = label("选择目标后可批量移除。", "TinyMuted")
        actions.addWidget(self.selection_hint)
        actions.addStretch(1)
        export = QPushButton("导出列表")
        export.setObjectName("Ghost")
        export.setIcon(icon("download", COLORS["muted"], 14))
        export.clicked.connect(self.export_file)
        self.remove_btn = QPushButton("移除所选")
        self.remove_btn.setObjectName("Danger")
        self.remove_btn.setIcon(icon("trash", COLORS["high"], 14))
        self.remove_btn.clicked.connect(self.remove_selected)
        self.clear_btn = QPushButton("清空全部")
        self.clear_btn.setObjectName("Ghost")
        self.clear_btn.clicked.connect(self.clear_all)
        actions.addWidget(export)
        actions.addWidget(self.remove_btn)
        actions.addWidget(self.clear_btn)
        list_card.body.addLayout(actions)
        self.body.addWidget(list_card)

        safety = Card(soft=True)
        safety_row = QHBoxLayout()
        safety_row.setContentsMargins(0, 0, 0, 0)
        safety_row.setSpacing(10)
        lock = QLabel()
        lock.setPixmap(icon("lock", COLORS["medium"], 18).pixmap(18, 18))
        safety_row.addWidget(lock, 0, Qt.AlignTop)
        text = QVBoxLayout()
        text.setSpacing(3)
        text.addWidget(label("范围与合规", "CardTitle"))
        note = label(
            "VulnLite 以单个主机为目标，不展开子域、IP 段或外部域名；爬虫和重定向都受"
            "同源同端口范围校验。请保留书面授权并在测试前确认窗口期。",
            "Muted",
        )
        note.setWordWrap(True)
        text.addWidget(note)
        safety_row.addLayout(text, 1)
        safety.body.addLayout(safety_row)
        self.body.addWidget(safety)
        self.body.addStretch(1)

    # ------------------------------------------------------------------
    def refresh(self) -> None:
        self.count_pill.setText(f"{len(self.targets)} TARGETS")
        self.table_stack.setCurrentIndex(0 if self.targets else 1)
        self._filter_rows()
        self.remove_btn.setEnabled(bool(self.targets))
        self.clear_btn.setEnabled(bool(self.targets))
        self.table_stack.setMinimumHeight(360)

    def _filter_rows(self) -> None:
        needle = self._filter.lower().strip()
        visible = 0
        for target in self.targets:
            text = f"{target.url} {target.host} {target.type_label}".lower()
            if not needle or needle in text:
                visible += 1
        self.table.setRowCount(0)
        self.table.setRowCount(visible)
        row = 0
        for target in self.targets:
            text = f"{target.url} {target.host} {target.type_label}".lower()
            if needle and needle not in text:
                continue
            self._fill_row(row, target)
            row += 1
        if self.targets:
            self.table_stack.setCurrentIndex(0)
        if self.selection_hint:
            self.selection_hint.setText(
                f"显示 {visible} / {len(self.targets)} 个目标 · 选择后可批量移除。"
            )

    def _fill_row(self, row: int, target: Target) -> None:
        first = QTableWidgetItem(target.url)
        first.setData(Qt.UserRole, target.id)
        first.setForeground(QColor(COLORS["text"]))
        first.setToolTip(target.url)
        self.table.setItem(row, 0, first)
        type_item = QTableWidgetItem(target.type_label)
        type_item.setForeground(QColor(COLORS["blue"]))
        self.table.setItem(row, 1, type_item)
        host_item = QTableWidgetItem(target.host)
        host_item.setForeground(QColor(COLORS["muted"]))
        self.table.setItem(row, 2, host_item)
        port_item = QTableWidgetItem(str(target.port))
        port_item.setTextAlignment(Qt.AlignCenter)
        port_item.setForeground(QColor(COLORS["muted"]))
        self.table.setItem(row, 3, port_item)
        added = target.created_at[:16].replace("T", " ")[5:]
        time_item = QTableWidgetItem(added)
        time_item.setForeground(QColor(COLORS["faint"]))
        self.table.setItem(row, 4, time_item)
        status = QTableWidgetItem("已就绪")
        status.setForeground(QColor(COLORS["accent"]))
        self.table.setItem(row, 5, status)
        delete = QPushButton()
        delete.setObjectName("IconOnly")
        delete.setIcon(icon("trash", COLORS["faint"], 15))
        delete.setToolTip(f"删除 {target.url}")
        delete.setCursor(Qt.PointingHandCursor)
        delete.clicked.connect(lambda _=False, item=target: self.delete_target(item))
        holder = QWidget()
        holder_layout = QHBoxLayout(holder)
        holder_layout.setContentsMargins(4, 2, 4, 2)
        holder_layout.addWidget(delete, 0, Qt.AlignCenter)
        self.table.setCellWidget(row, 6, holder)

    # ------------------------------------------------------------------
    def add_from_input(self) -> None:
        raw = self.input.text().strip()
        if not raw:
            self._feedback("请输入一个目标。", warning=True)
            self.input.setFocus()
            return
        self._add_many([raw], clear_input=True)

    def _add_many(self, values: list[str], *, clear_input: bool = False) -> None:
        added = 0
        duplicates = 0
        invalid: list[str] = []
        for raw in values:
            try:
                target = parse_target(raw, self.targets)
            except DuplicateTargetError:
                duplicates += 1
                continue
            except TargetValidationError as exc:
                invalid.append(f"{raw}（{exc}）")
                continue
            self.targets.append(target)
            added += 1
        if added:
            try:
                self.store.save(self.targets)
            except OSError as exc:
                self.toast.emit(f"目标保存失败：{exc}", "error")
            self.refresh()
            self.targets_changed.emit()
            if clear_input:
                self.input.clear()
            self._feedback(f"已添加 {added} 个目标。", warning=False)
            self.toast.emit(f"已添加 {added} 个目标", "success")
        if duplicates:
            self._feedback(f"{duplicates} 个重复目标已自动跳过。", warning=True)
        if invalid:
            preview = "；".join(invalid[:3])
            suffix = "…" if len(invalid) > 3 else ""
            self._feedback(
                f"{len(invalid)} 个目标格式不合法：{preview}{suffix}",
                warning=True,
            )
        if not added and not duplicates and not invalid:
            self._feedback("未添加任何目标。", warning=True)

    def _feedback(self, message: str, *, warning: bool) -> None:
        self.feedback.setText(message)
        self.feedback.setStyleSheet(
            f"color:{COLORS['medium'] if warning else COLORS['accent']};"
            "font-size:11px;padding-top:2px;"
        )
        self.feedback.setVisible(True)
        QTimer.singleShot(7000, self.feedback.hide)

    def delete_target(self, target: Target) -> None:
        if not ask_confirm(
            self,
            "移除目标",
            f"确定移除 {target.url} 吗？",
            "仅从本机目标清单移除，不会访问网络。",
            confirm_text="移除",
        ):
            return
        self.targets = [item for item in self.targets if item.id != target.id]
        self._persist()
        self.toast.emit("目标已移除", "info")

    def remove_selected(self) -> None:
        rows = sorted({index.row() for index in self.table.selectedIndexes()}, reverse=True)
        selected: list[str] = []
        for row in rows:
            item = self.table.item(row, 0)
            if item:
                selected.append(str(item.data(Qt.UserRole)))
        if not selected:
            self.toast.emit("请先在表格中选择要移除的目标", "warning")
            return
        if not ask_confirm(
            self,
            "批量移除",
            f"确定移除选中的 {len(selected)} 个目标吗？",
            "该操作只修改本地目标清单。",
            confirm_text="移除",
        ):
            return
        ids = set(selected)
        self.targets = [item for item in self.targets if item.id not in ids]
        self._persist()
        self.toast.emit(f"已移除 {len(selected)} 个目标", "success")

    def clear_all(self) -> None:
        if not self.targets:
            return
        if not ask_confirm(
            self,
            "清空目标",
            f"确定清空全部 {len(self.targets)} 个目标吗？",
            "扫描历史与报告不会被删除。",
            confirm_text="清空全部",
        ):
            return
        self.targets.clear()
        self._persist()
        self.toast.emit("目标清单已清空", "info")

    def _persist(self) -> None:
        try:
            self.store.save(self.targets)
        except OSError as exc:
            self.toast.emit(f"保存目标失败：{exc}", "error")
        self.refresh()
        self.targets_changed.emit()

    # ------------------------------------------------------------------
    def open_bulk(self) -> None:
        dialog = BulkTargetDialog(self)
        if dialog.exec_() != dialog.Accepted:
            return
        values = dialog.values()
        if not values:
            self.toast.emit("没有可导入的目标", "warning")
            return
        self._add_many(values)

    def import_file(self) -> None:
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "导入目标列表",
            str(Path.home()),
            "文本文件 (*.txt *.csv);;所有文件 (*.*)",
        )
        if not filename:
            return
        try:
            content = Path(filename).read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            self.toast.emit(f"读取文件失败：{exc}", "error")
            return
        values = [
            line.strip()
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if not values:
            self.toast.emit("文件中没有有效行", "warning")
            return
        self._add_many(values)

    def export_file(self) -> None:
        if not self.targets:
            self.toast.emit("目标清单为空", "warning")
            return
        filename, _ = QFileDialog.getSaveFileName(
            self,
            "导出目标列表",
            str(Path.home() / "vulnlite_targets.txt"),
            "文本文件 (*.txt)",
        )
        if not filename:
            return
        try:
            Path(filename).write_text(
                "# VulnLite target inventory\n"
                + "\n".join(target.url for target in self.targets)
                + "\n",
                encoding="utf-8",
            )
            self.toast.emit(f"目标列表已导出：{Path(filename).name}", "success")
        except OSError as exc:
            self.toast.emit(f"导出失败：{exc}", "error")

    def _on_filter(self, text: str) -> None:
        self._filter = text
        self._filter_rows()
