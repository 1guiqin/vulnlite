"""End-to-end desktop flow against the local lab (offscreen-safe)."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_QPA_FONTDIR", r"C:\Windows\Fonts")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PyQt5.QtCore import Qt  # noqa: E402
from PyQt5.QtGui import QFont, QFontDatabase  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402

from tests.mock_server import LabServer  # noqa: E402
from vulnlite.config import AppPaths  # noqa: E402
from vulnlite.ui.icons import app_icon  # noqa: E402
from vulnlite.ui.theme import APP_QSS  # noqa: E402
from vulnlite.ui.window import MainWindow  # noqa: E402


def main() -> int:
    with LabServer() as lab, tempfile.TemporaryDirectory() as temp:
        app = QApplication.instance() or QApplication([])
        for name in ("msyh.ttc", "msyhbd.ttc", "consola.ttf"):
            path = Path(r"C:\Windows\Fonts") / name
            if path.exists():
                QFontDatabase.addApplicationFont(str(path))
        app.setStyle("Fusion")
        app.setFont(QFont("Microsoft YaHei UI", 9))
        app.setStyleSheet(APP_QSS)
        app.setWindowIcon(app_icon())

        window = MainWindow(AppPaths(Path(temp) / "data").ensure())
        window.resize(1360, 880)
        window.show()
        app.processEvents()
        print("window ready", flush=True)

        window.page_targets.input.setText(lab.base_url)
        window.page_targets.add_from_input()
        app.processEvents()
        print("target added", flush=True)
        assert len(window.page_targets.targets) == 1
        scan = window.page_scan
        scan.port_preset.setCurrentIndex(scan.port_preset.findData("custom"))
        scan.custom_ports.setText(str(lab.port))
        scan.depth_spin.setValue(1)
        scan.pages_spin.setValue(8)
        scan.screenshot_switch.setChecked(False)
        scan.auto_report.setChecked(True)
        scan.auth_check.setChecked(True)
        print("starting scan", flush=True)
        scan._start_clicked()
        print("worker", window.worker, flush=True)
        deadline = time.monotonic() + 90
        while window.worker is not None and window.worker.isRunning():
            app.processEvents()
            time.sleep(0.03)
            if time.monotonic() > deadline:
                raise TimeoutError("scan worker did not finish")
        for _ in range(20):
            app.processEvents()
        if window.bundle is None:
            raise RuntimeError("no bundle produced")
        print("bundle", window.bundle.bundle_id, "findings", window.bundle.total_findings)
        print("pages", window.pages.count(), "current", window._current_page)
        print("result rows", window.page_results.table.rowCount())
        print("report preview", len(window.page_reports.preview.toPlainText()))
        print("log lines", len(scan.log_console.toPlainText().splitlines()))
        print("auto report", window.last_report_path)
        assert window.bundle.total_findings > 0
        assert window.page_results.table.rowCount() > 0
        assert window.page_reports.preview.toPlainText()
        assert window._current_page == "results"
        assert window.last_report_path is not None
        assert window.last_report_path.is_file()
        window.close()
        app.processEvents()
    print("ui e2e ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
