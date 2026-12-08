"""VulnLite desktop launcher."""

from __future__ import annotations

import ctypes
import logging
import os
import sys
import traceback
from pathlib import Path

from PyQt5.QtCore import QLocale, Qt, QTimer
from PyQt5.QtGui import QFont, QFontDatabase
from PyQt5.QtWidgets import QApplication, QMessageBox

# Keep the project importable when launched by double-click from any cwd.
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from vulnlite.config import APP_NAME, APP_VERSION, AppPaths  # noqa: E402
from vulnlite.ui.icons import app_icon  # noqa: E402
from vulnlite.ui.theme import APP_QSS  # noqa: E402
from vulnlite.ui.window import MainWindow  # noqa: E402


def _configure_logging(paths: AppPaths) -> None:
    logging.basicConfig(
        filename=str(paths.log_file),
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        encoding="utf-8",
    )


def _set_windows_app_id() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "VulnLite.Security.Scanner.1"
        )
    except Exception:
        pass


def _configure_font_env() -> None:
    if os.name == "nt":
        font_dir = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
        os.environ.setdefault("QT_QPA_FONTDIR", str(font_dir))


def _load_system_fonts() -> None:
    """Register common Windows fonts explicitly for minimal deployments."""
    if os.name != "nt":
        return
    font_dir = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    for name in ("msyh.ttc", "msyhbd.ttc", "segoeui.ttf", "consola.ttf"):
        path = font_dir / name
        if path.is_file():
            try:
                QFontDatabase.addApplicationFont(str(path))
            except Exception:
                pass


def _run_dirsearch_check(argv: list[str]) -> int:
    """Headless diagnostic used to verify dirsearch in a frozen build.

    Usage: VulnLite.exe --dirsearch-check <url> <output.json>
    """
    import json
    from urllib.parse import urlsplit

    from vulnlite.dirsearch_scanner import (
        DIRSEARCH_VERSION,
        DirsearchScanner,
        dirsearch_available,
    )
    from vulnlite.http_client import HttpClient

    try:
        index = argv.index("--dirsearch-check")
        url = argv[index + 1]
        output = Path(argv[index + 2])
    except (ValueError, IndexError):
        return 2
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    client = HttpClient(host, {port}, timeout=8, rate_limit=0)
    try:
        scanner = DirsearchScanner(client, timeout=6)
        report = scanner.scan(url)
        payload = {
            "available": dirsearch_available(),
            "version": DIRSEARCH_VERSION,
            "engine": report.engine,
            "tested": report.tested,
            "requests": client.request_count,
            "errors": report.errors,
            "results": [
                {
                    "path": item.path,
                    "status": item.status,
                    "category": item.category,
                }
                for item in report.directories
            ],
        }
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return 0 if dirsearch_available() and not report.errors else 3
    finally:
        client.close()


def main() -> int:
    _set_windows_app_id()
    if "--dirsearch-check" in sys.argv:
        return _run_dirsearch_check(sys.argv)
    _configure_font_env()
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    app = QApplication(sys.argv)
    _load_system_fonts()
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName("VulnLite 漏洞扫描器")
    app.setApplicationVersion(APP_VERSION)
    app.setOrganizationName("VulnLite")
    app.setWindowIcon(app_icon())
    app.setStyle("Fusion")
    QLocale.setDefault(QLocale(QLocale.Chinese, QLocale.China))
    font = QFont("Microsoft YaHei UI", 9)
    font.setStyleStrategy(QFont.PreferAntialias)
    app.setFont(font)
    app.setStyleSheet(APP_QSS)

    paths = AppPaths().ensure()
    _configure_logging(paths)

    def handle_exception(exc_type, exc_value, exc_tb):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        detail = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        logging.critical("Unhandled exception:\n%s", detail)
        box = QMessageBox()
        box.setIcon(QMessageBox.Critical)
        box.setWindowTitle("VulnLite 发生异常")
        box.setText("应用遇到未处理的异常。")
        box.setInformativeText(f"{exc_value}\n\n详细信息已写入：\n{paths.log_file}")
        box.exec_()

    sys.excepthook = handle_exception
    window = MainWindow(paths)
    window.show()
    if "--smoke-test" in sys.argv:
        QTimer.singleShot(1200, app.quit)
    return app.exec_()


if __name__ == "__main__":
    raise SystemExit(main())
