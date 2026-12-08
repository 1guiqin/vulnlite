from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_QPA_FONTDIR", r"C:\Windows\Fonts")

from PyQt5.QtCore import Qt  # noqa: E402
from PyQt5.QtGui import QFont, QFontDatabase  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402

from vulnlite.config import AppPaths  # noqa: E402
from vulnlite.models import ScanOptions  # noqa: E402
from vulnlite.ui.icons import app_icon  # noqa: E402
from vulnlite.ui.theme import APP_QSS  # noqa: E402
from vulnlite.ui.window import MainWindow  # noqa: E402
from vulnlite.ui.worker import ScanWorker  # noqa: E402


class UISmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
        QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
        cls.app = QApplication.instance() or QApplication([])
        for name in ("msyh.ttc", "msyhbd.ttc", "consola.ttf"):
            path = Path(r"C:\Windows\Fonts") / name
            if path.exists():
                QFontDatabase.addApplicationFont(str(path))
        cls.app.setStyle("Fusion")
        cls.app.setFont(QFont("Microsoft YaHei UI", 9))
        cls.app.setStyleSheet(APP_QSS)
        cls.app.setWindowIcon(app_icon())

    def test_window_and_target_flow(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = AppPaths(Path(temp) / "data").ensure()
            window = MainWindow(paths)
            window.resize(1280, 850)
            window.show()
            for _ in range(5):
                self.app.processEvents()
            self.assertEqual(window.pages.count(), 5)
            for key in ("overview", "targets", "scan", "results", "reports"):
                window.navigate(key)
                self.app.processEvents()
                self.assertEqual(window._current_page, key)

            targets = window.page_targets
            targets.input.setText("example.com")
            targets.add_from_input()
            self.app.processEvents()
            self.assertEqual(len(targets.targets), 1)
            targets.input.setText("http://example.com/")
            targets.add_from_input()
            self.app.processEvents()
            self.assertEqual(len(targets.targets), 1, "duplicate should be rejected")
            self.assertEqual(window.page_scan.target_list.count(), 1)
            options = window.page_scan.build_options()
            self.assertTrue(options.dir_brute)
            self.assertTrue(options.sqli)
            self.assertTrue(options.xss)
            self.assertGreater(window.size().width(), 1000)
            window.close()
            self.app.processEvents()

    def test_worker_emits_events_via_qthread(self):
        """Regression: custom signal must not shadow QObject.event()."""
        with tempfile.TemporaryDirectory() as temp:
            paths = AppPaths(Path(temp) / "data").ensure()
            worker = ScanWorker(ScanOptions(), [], paths)
            received: list[str] = []
            completed: list[object] = []
            worker.scan_event.connect(lambda kind, _data: received.append(kind))
            worker.completed.connect(completed.append)
            worker.start()
            self.assertTrue(worker.wait(10_000))
            for _ in range(10):
                self.app.processEvents()
            self.assertIn("scan_start", received)
            self.assertIn("done", received)
            self.assertEqual(len(completed), 1)


if __name__ == "__main__":
    unittest.main()
