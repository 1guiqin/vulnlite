"""Visual language for VulnLite: deep navy, mint signal, warm risk colors."""

from __future__ import annotations

COLORS = {
    "bg": "#07111f",
    "sidebar": "#091423",
    "panel": "#0e1a2c",
    "panel2": "#101f33",
    "panel3": "#0b1727",
    "border": "#1e3149",
    "border_soft": "#17273c",
    "text": "#e7eef8",
    "text_soft": "#b9c7d8",
    "muted": "#7f93ad",
    "faint": "#526780",
    "accent": "#42d9a4",
    "accent_dim": "#173a34",
    "blue": "#5aa7ff",
    "purple": "#9b8cff",
    "high": "#ff7385",
    "medium": "#f4b860",
    "low": "#59c8ff",
    "info": "#8598b2",
    "danger_bg": "#351723",
    "success": "#42d9a4",
}

RISK_COLORS = {
    "high": COLORS["high"],
    "medium": COLORS["medium"],
    "low": COLORS["low"],
    "info": COLORS["info"],
}


APP_QSS = r"""
* {
    font-family: "Microsoft YaHei UI", "Segoe UI", "PingFang SC", sans-serif;
    outline: none;
}
QWidget {
    color: #dce7f5;
    font-size: 13px;
}
QMainWindow, QWidget#AppRoot {
    background: #07111f;
}
QWidget#Page {
    background: transparent;
}
QScrollArea, QScrollArea > QWidget > QWidget {
    background: transparent;
    border: none;
}
QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #253a56;
    min-height: 28px;
    border-radius: 4px;
}
QScrollBar::handle:vertical:hover { background: #355071; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar:horizontal {
    background: transparent;
    height: 10px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: #253a56;
    min-width: 28px;
    border-radius: 4px;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }

QWidget#Sidebar {
    background: #091423;
    border-right: 1px solid #17283e;
}
QWidget#TopBar {
    background: #081421;
    border-bottom: 1px solid #17283e;
}
QLabel#BrandName {
    color: #f3f9ff;
    font-size: 17px;
    font-weight: 700;
    letter-spacing: 2px;
}
QLabel#BrandSub {
    color: #5d7694;
    font-size: 10px;
    letter-spacing: 1px;
}
QLabel#NavGroup {
    color: #4d647f;
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 2px;
    padding: 4px 10px;
}
QPushButton#NavButton {
    background: transparent;
    border: 1px solid transparent;
    border-radius: 9px;
    color: #8ea2bb;
    font-size: 13px;
    font-weight: 500;
    padding: 10px 12px;
    text-align: left;
}
QPushButton#NavButton:hover {
    background: #0f1e31;
    color: #dbe8f7;
}
QPushButton#NavButton:checked {
    background: #102c2a;
    border: 1px solid #1e4b43;
    color: #7df2cc;
}
QFrame#SideNotice {
    background: #0c1a2b;
    border: 1px solid #1b3048;
    border-radius: 12px;
}
QLabel#SideNoticeTitle {
    color: #b9cbe0;
    font-size: 12px;
    font-weight: 600;
}
QLabel#SideNoticeText {
    color: #647b96;
    font-size: 10px;
    line-height: 1.5;
}
QLabel#VersionLabel {
    color: #425870;
    font-size: 10px;
}
QLabel#TopTitle {
    color: #f2f8ff;
    font-size: 21px;
    font-weight: 700;
}
QLabel#TopSubtitle {
    color: #7188a3;
    font-size: 11px;
    margin-top: 2px;
}
QFrame#TopDivider {
    background: #1b2d44;
    max-width: 1px;
}

QFrame#Card {
    background: #0e1a2c;
    border: 1px solid #1e3149;
    border-radius: 14px;
}
QFrame#CardSoft {
    background: #0b1727;
    border: 1px solid #192b42;
    border-radius: 14px;
}
QFrame#Inset {
    background: #0a1626;
    border: 1px solid #182c44;
    border-radius: 10px;
}
QFrame#Hero {
    border: 1px solid #235048;
    border-radius: 18px;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 #0f2a2a, stop:0.35 #0d2032, stop:0.72 #0c1b2f, stop:1 #10192e);
}
QLabel#HeroEyebrow {
    color: #62e6ba;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 2px;
}
QLabel#HeroTitle {
    color: #f4fbff;
    font-size: 27px;
    font-weight: 700;
}
QLabel#HeroText {
    color: #94abc2;
    font-size: 12px;
}
QLabel#SectionTitle {
    color: #eaf2fc;
    font-size: 15px;
    font-weight: 600;
}
QLabel#SectionSub {
    color: #6e849f;
    font-size: 11px;
}
QLabel#CardTitle {
    color: #dce9f7;
    font-size: 13px;
    font-weight: 600;
}
QLabel#Muted {
    color: #7288a3;
    font-size: 11px;
}
QLabel#TinyMuted {
    color: #506782;
    font-size: 10px;
}
QLabel#Value {
    color: #f3f9ff;
    font-size: 30px;
    font-weight: 700;
}
QLabel#StatLabel {
    color: #7f95b0;
    font-size: 11px;
}
QLabel#StatHint {
    color: #536a85;
    font-size: 10px;
}
QLabel#AccentText {
    color: #5ee7bc;
    font-size: 11px;
}
QLabel#DangerText {
    color: #ff8494;
    font-size: 11px;
}
QFrame#IconTile {
    border-radius: 10px;
    background: #112a2d;
}
QLabel#IconGlyph {
    color: #5de6bc;
    font-size: 17px;
    font-weight: 700;
}
QLabel#RiskBadge {
    border-radius: 8px;
    padding: 2px 9px;
    font-size: 10px;
    font-weight: 700;
}
QLabel[risk="high"] {
    background: #361823;
    color: #ff8a99;
    border: 1px solid #5c2635;
}
QLabel[risk="medium"] {
    background: #352819;
    color: #ffc875;
    border: 1px solid #5b4323;
}
QLabel[risk="low"] {
    background: #112d3d;
    color: #6bd4ff;
    border: 1px solid #1f4f66;
}
QLabel[risk="info"] {
    background: #152337;
    color: #9db0c8;
    border: 1px solid #273d58;
}
QLabel#Pill {
    background: #102335;
    border: 1px solid #233b55;
    border-radius: 10px;
    color: #9fb4cc;
    font-size: 10px;
    padding: 3px 10px;
}
QLabel#PillAccent {
    background: #102d29;
    border: 1px solid #215248;
    border-radius: 10px;
    color: #6feac2;
    font-size: 10px;
    padding: 3px 10px;
}
QLabel#PillWarn {
    background: #2f2718;
    border: 1px solid #554227;
    border-radius: 10px;
    color: #f6c877;
    font-size: 10px;
    padding: 3px 10px;
}

QPushButton {
    background: #13243a;
    border: 1px solid #29415e;
    border-radius: 9px;
    color: #d9e6f5;
    padding: 8px 14px;
    font-size: 12px;
}
QPushButton:hover {
    background: #182c46;
    border-color: #3a587b;
}
QPushButton:pressed {
    background: #0f1e31;
}
QPushButton:disabled {
    color: #4b617a;
    background: #0d1929;
    border-color: #1a2b40;
}
QPushButton#Primary {
    background: #43d9a4;
    border: 1px solid #43d9a4;
    color: #04241b;
    font-weight: 700;
    padding: 9px 18px;
}
QPushButton#Primary:hover {
    background: #60e7b8;
    border-color: #60e7b8;
}
QPushButton#Primary:pressed { background: #35bf90; }
QPushButton#Primary:disabled {
    background: #14352d;
    border-color: #1d443a;
    color: #4f7b6f;
}
QPushButton#Ghost {
    background: transparent;
    border: 1px solid #2a405c;
    color: #a9bdd4;
}
QPushButton#Ghost:hover {
    background: #101f33;
    color: #e4effb;
}
QPushButton#Danger {
    background: #2c1721;
    border: 1px solid #552639;
    color: #ff8c9c;
}
QPushButton#Danger:hover { background: #3a1c29; }
QPushButton#IconOnly {
    background: transparent;
    border: none;
    padding: 5px;
}
QPushButton#IconOnly:hover {
    background: #13243a;
    border-radius: 7px;
}
QPushButton#LinkButton {
    background: transparent;
    border: none;
    color: #5de6bc;
    padding: 2px;
    text-align: left;
}
QPushButton#LinkButton:hover { color: #8bf3d2; }

QLineEdit, QPlainTextEdit, QTextEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background: #091523;
    border: 1px solid #233954;
    border-radius: 8px;
    padding: 8px 10px;
    color: #dce9f8;
    selection-background-color: #1c6254;
    selection-color: #f4fffc;
}
QLineEdit:hover, QPlainTextEdit:hover, QTextEdit:hover, QComboBox:hover,
QSpinBox:hover, QDoubleSpinBox:hover {
    border-color: #315173;
}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus,
QSpinBox:focus, QDoubleSpinBox:focus {
    border-color: #42d9a4;
    background: #0a1727;
}
QLineEdit#BigInput {
    padding: 11px 13px;
    font-size: 13px;
    background: #0a1727;
}
QComboBox {
    padding-right: 26px;
}
QComboBox::drop-down {
    subcontrol-origin: padding;
    subcontrol-position: top right;
    width: 24px;
    border: none;
}
QComboBox QAbstractItemView {
    background: #0d1b2c;
    border: 1px solid #2a425e;
    border-radius: 6px;
    selection-background-color: #153b36;
    selection-color: #eafff8;
    padding: 4px;
    outline: none;
}
QSpinBox::up-button, QDoubleSpinBox::up-button,
QSpinBox::down-button, QDoubleSpinBox::down-button {
    width: 18px;
    background: #102136;
    border: none;
}
QCheckBox {
    spacing: 8px;
    color: #aebfd3;
    font-size: 12px;
}
QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border: 1px solid #36526f;
    border-radius: 4px;
    background: #091523;
}
QCheckBox::indicator:hover { border-color: #4d7399; }
QCheckBox::indicator:checked {
    background: #42d9a4;
    border-color: #42d9a4;
}
QRadioButton { spacing: 8px; color: #aebfd3; }

QListWidget {
    background: #091523;
    border: 1px solid #1d3149;
    border-radius: 10px;
    padding: 5px;
    outline: none;
}
QListWidget::item {
    padding: 7px 8px;
    border-radius: 6px;
    color: #b9c9dc;
}
QListWidget::item:hover { background: #0f2034; }
QListWidget::item:selected {
    background: #12332e;
    color: #dffdf5;
}

QTableWidget, QTableView {
    background: transparent;
    alternate-background-color: #0c1929;
    border: none;
    gridline-color: transparent;
    selection-background-color: #123330;
    selection-color: #f1fffb;
    outline: none;
}
QTableWidget::item, QTableView::item {
    padding: 7px 8px;
    border-bottom: 1px solid #15263b;
}
QTableWidget::item:selected, QTableView::item:selected {
    background: #123330;
    color: #f1fffb;
}
QHeaderView::section {
    background: #0b1726;
    color: #7188a3;
    border: none;
    border-bottom: 1px solid #1c2e45;
    padding: 8px;
    font-size: 10px;
    font-weight: 600;
}
QTableCornerButton::section {
    background: #0b1726;
    border: none;
}

QProgressBar {
    background: #0a1625;
    border: none;
    border-radius: 4px;
    height: 8px;
    text-align: center;
    color: transparent;
}
QProgressBar::chunk {
    background: #42d9a4;
    border-radius: 4px;
}
QProgressBar#RiskBarHigh::chunk { background: #ff7385; }
QProgressBar#RiskBarMedium::chunk { background: #f4b860; }
QProgressBar#RiskBarLow::chunk { background: #59c8ff; }

QTabWidget::pane {
    border: 1px solid #1c2f47;
    border-radius: 10px;
    background: #0b1727;
    top: -1px;
}
QTabBar::tab {
    background: transparent;
    color: #7389a3;
    border: none;
    padding: 8px 14px;
    margin-right: 4px;
    font-size: 11px;
}
QTabBar::tab:selected {
    color: #6beac3;
    border-bottom: 2px solid #42d9a4;
}
QTabBar::tab:hover { color: #c5d7e9; }

QSplitter::handle {
    background: #17283d;
    width: 1px;
    height: 1px;
}
QToolTip {
    background: #13243a;
    color: #dce8f6;
    border: 1px solid #2b4664;
    padding: 5px 8px;
    border-radius: 4px;
}
QMenu {
    background: #0d1a2b;
    border: 1px solid #273e59;
    padding: 6px;
}
QMenu::item {
    padding: 7px 22px 7px 12px;
    border-radius: 5px;
}
QMenu::item:selected {
    background: #14352f;
    color: #dffff6;
}
QStatusBar {
    background: #081421;
    border-top: 1px solid #17283d;
    color: #5c748f;
    font-size: 10px;
}
QStatusBar::item { border: none; }
QMessageBox, QDialog {
    background: #0c1827;
}
QDialog QLabel { color: #cbd9e8; }
QFrame#LogFrame {
    background: #07131f;
    border: 1px solid #1b2f46;
    border-radius: 12px;
}
QTextEdit#LogConsole {
    background: transparent;
    border: none;
    color: #8ba2bb;
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 11px;
    padding: 6px;
}
QTextEdit#Evidence {
    background: #081522;
    border: 1px solid #1b3047;
    border-radius: 8px;
    color: #a9c3d8;
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 11px;
    padding: 8px;
}
QFrame#Toast {
    background: #11283a;
    border: 1px solid #2c5870;
    border-radius: 10px;
}
QLabel#ToastText {
    color: #e5f5ff;
    font-size: 12px;
    padding: 4px 8px;
}
QLabel#StageDot {
    border-radius: 4px;
    background: #263a53;
    min-width: 8px;
    max-width: 8px;
    min-height: 8px;
    max-height: 8px;
}
QLabel#StageDot[status="running"] { background: #42d9a4; }
QLabel#StageDot[status="done"] { background: #2c7f69; }
QLabel#StageDot[status="skipped"] { background: #41556d; }
QLabel#StageDot[status="error"] { background: #ff7385; }
QLabel#StageStatus {
    color: #7289a3;
    font-size: 10px;
}
QLabel#StageName {
    color: #c1d0e2;
    font-size: 11px;
}
QWidget#StageRow[status="running"] {
    background: #0c2023;
    border-radius: 6px;
}
QLabel#StageStatus[status="done"] { color: #57c7a5; }
QLabel#StageStatus[status="running"] { color: #7cf0ca; }
QLabel#StageStatus[status="error"] { color: #ff8494; }
QLabel#StageStatus[status="skipped"] { color: #50647b; }
QLabel#FilterLabel {
    color: #657d99;
    font-size: 10px;
}
QLabel#BigPercent {
    color: #f6fbff;
    font-size: 34px;
    font-weight: 700;
}
QLabel#PercentSuffix {
    color: #6b839e;
    font-size: 12px;
}
QFrame#Divider {
    background: #172a41;
    max-height: 1px;
    min-height: 1px;
    border: none;
}
QFrame#ScreenshotFrame {
    background: #081421;
    border: 1px solid #1e344c;
    border-radius: 10px;
}
QScrollArea#ConsoleScroll, QScrollArea#ConsoleScroll > QWidget > QWidget {
    background: transparent;
    border: none;
}
"""
