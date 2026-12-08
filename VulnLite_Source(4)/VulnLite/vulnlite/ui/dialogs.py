"""Modal dialogs used by the desktop UI."""

from __future__ import annotations

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..config import APP_VERSION, find_browser
from ..config import AppPaths
from ..dirsearch_scanner import dirsearch_label
from ..risk_model import RiskModel
from .icons import icon, logo_pixmap
from .theme import COLORS
from .widgets import Pill, divider, label


def ask_confirm(
    parent: QWidget | None,
    title: str,
    text: str,
    informative: str = "",
    confirm_text: str = "确认",
) -> bool:
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Warning)
    box.setWindowTitle(title)
    box.setText(text)
    if informative:
        box.setInformativeText(informative)
    accept = box.addButton(confirm_text, QMessageBox.AcceptRole)
    box.addButton("取消", QMessageBox.RejectRole)
    box.setDefaultButton(accept)
    box.exec_()
    return box.clickedButton() is accept


class BulkTargetDialog(QDialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("批量添加目标")
        self.setModal(True)
        self.setMinimumSize(620, 430)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 18)
        layout.setSpacing(12)
        title = label("批量导入目标", "SectionTitle")
        layout.addWidget(title)
        note = label(
            "每行一个 IP、域名或 URL。重复目标和格式错误项会被自动跳过，"
            "不会发起任何网络请求。",
            "Muted",
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        self.editor = QPlainTextEdit()
        self.editor.setPlaceholderText(
            "192.168.1.10\n"
            "example.com\n"
            "https://example.com/login\n"
            "127.0.0.1:8000"
        )
        self.editor.setMinimumHeight(240)
        layout.addWidget(self.editor, 1)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel = QPushButton("取消")
        cancel.setObjectName("Ghost")
        cancel.clicked.connect(self.reject)
        add = QPushButton("添加目标")
        add.setObjectName("Primary")
        add.setIcon(icon("plus", "#04241b", 14))
        add.clicked.connect(self.accept)
        buttons.addWidget(cancel)
        buttons.addWidget(add)
        layout.addLayout(buttons)

    def values(self) -> list[str]:
        return [
            line.strip()
            for line in self.editor.toPlainText().splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]


class AboutDialog(QDialog):
    def __init__(self, paths: AppPaths, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("关于 VulnLite")
        self.setMinimumWidth(600)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 20)
        layout.setSpacing(13)
        head = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(logo_pixmap(58))
        head.addWidget(logo)
        text = QVBoxLayout()
        text.setSpacing(2)
        name = label("VulnLite", "BrandName")
        name.setStyleSheet("font-size:22px;letter-spacing:1px;")
        text.addWidget(name)
        text.addWidget(label(f"轻量级自动化漏洞扫描器 · v{APP_VERSION}", "Muted"))
        head.addLayout(text)
        head.addStretch(1)
        head.addWidget(Pill("LOCAL FIRST", "accent"))
        layout.addLayout(head)
        layout.addWidget(divider())
        body = label(
            "VulnLite 将端口探测、同源爬虫、目录发现、SQLi / XSS 启发式检测、"
            "无头浏览器截图、图像识别与本地机器学习风险分级整合进一条自动化流水线。\n\n"
            "所有扫描逻辑均在本地运行，目标列表、报告和截图只保存在本机数据目录。"
            "SQLi / XSS 探测为只读测试，但任何扫描都必须先获得目标所有者的明确授权。",
            "Muted",
        )
        body.setWordWrap(True)
        layout.addWidget(body)
        model = RiskModel.instance().info
        browser = find_browser()
        info_rows = [
            ("数据目录", str(paths.root)),
            ("目录引擎", dirsearch_label()),
            ("浏览器引擎", str(browser) if browser else "未检测到 Edge / Chrome"),
            (
                "风险模型",
                f"{model['name']} · {model['samples']} 样本 · "
                f"准确率 {model['train_accuracy']:.1%}",
            ),
        ]
        for key, value in info_rows:
            row = QHBoxLayout()
            key_label = label(key, "Muted")
            key_label.setFixedWidth(78)
            row.addWidget(key_label)
            value_label = label(value, "TinyMuted")
            value_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
            value_label.setWordWrap(True)
            row.addWidget(value_label, 1)
            layout.addLayout(row)
        layout.addWidget(divider())
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.button(QDialogButtonBox.Close).setText("关闭")
        buttons.rejected.connect(self.reject)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)
