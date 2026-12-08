import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont
from PyQt5.QtWidgets import QApplication

from vulnlite.config import AppPaths
from vulnlite.ui.icons import app_icon
from vulnlite.ui.theme import APP_QSS
from vulnlite.ui.window import MainWindow

QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
app = QApplication(sys.argv)
app.setStyle("Fusion")
app.setFont(QFont("Microsoft YaHei UI", 9))
app.setStyleSheet(APP_QSS)
app.setWindowIcon(app_icon())
paths = AppPaths(Path(tempfile.mkdtemp(prefix="vulnlite-ui-")))
window = MainWindow(paths)
window.resize(1440, 920)
window.show()
for _ in range(8):
    app.processEvents()
print("shown", window.size().width(), window.size().height(), "pages", window.pages.count())
for key in ("overview", "targets", "scan", "results", "reports"):
    window.navigate(key)
    for _ in range(4):
        app.processEvents()
    out = Path("ui_shot_" + key + ".png")
    window.grab().save(str(out))
    print(key, out.exists(), out.stat().st_size if out.exists() else 0)
window.close()
app.processEvents()
print("ok")
