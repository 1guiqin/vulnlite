"""Build a reproducible local demo scan and capture product screenshots.

The demo only targets a local mock server. Browser screenshots are unavailable
inside this sandbox, so two representative lab pages are rendered locally to
exercise the real image-analysis pipeline (geometry, colour, form metadata).
"""

from __future__ import annotations

import os
import shutil
import sys
import threading
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_QPA_FONTDIR", r"C:\Windows\Fonts")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PIL import Image, ImageDraw  # noqa: E402
from PyQt5.QtCore import Qt  # noqa: E402
from PyQt5.QtGui import QFont, QFontDatabase  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402

from tests.mock_server import LabServer  # noqa: E402
from vulnlite.config import AppPaths  # noqa: E402
from vulnlite.engine import ScanEngine  # noqa: E402
from vulnlite.image_analysis import analyze_screenshot  # noqa: E402
from vulnlite.models import (  # noqa: E402
    ScanBundle,
    ScanOptions,
    ScreenshotRecord,
    short_id,
)
from vulnlite.risk_model import RiskModel, apply_ml_and_aggregate  # noqa: E402
from vulnlite.screenshot import _font  # noqa: E402
from vulnlite.storage import ScanHistory, TargetStore  # noqa: E402
from vulnlite.target_utils import parse_target  # noqa: E402
from vulnlite.ui.icons import app_icon  # noqa: E402
from vulnlite.ui.theme import APP_QSS  # noqa: E402
from vulnlite.ui.window import MainWindow  # noqa: E402


ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "demo_output"
DATA = OUT / "data"
SHOTS = ROOT / "docs" / "screenshots"


def render_login(path: Path) -> None:
    image = Image.new("RGB", (1280, 800), "#eef3fa")
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 1280, 66), fill="#ffffff")
    for i, color in enumerate(("#ff6b6b", "#f7c948", "#3ddc97")):
        draw.ellipse((24 + i * 24, 25, 38 + i * 24, 39), fill=color)
    draw.rounded_rectangle((160, 14, 920, 52), radius=12, fill="#f2f5fa")
    draw.text((180, 23), "http://127.0.0.1:8765/login.php", font=_font(15), fill="#65758a")
    draw.rounded_rectangle((360, 128, 920, 650), radius=20, fill="#ffffff", outline="#d6e2f0", width=2)
    draw.rounded_rectangle((392, 158, 888, 190), radius=7, fill="#e8f2ff")
    draw.text((410, 164), "AUTHORIZED TEST LAB", font=_font(13, True), fill="#2f6da8")
    draw.text((408, 222), "Sign in to Console", font=_font(36, True), fill="#17263d")
    draw.text((408, 276), "Use your corporate account to continue", font=_font(16), fill="#7c8da5")
    draw.text((408, 326), "Username", font=_font(14, True), fill="#43556d")
    draw.rounded_rectangle((408, 354, 872, 404), radius=9, fill="#fbfdff", outline="#c8d5e5", width=2)
    draw.text((424, 368), "analyst@example.com", font=_font(15), fill="#677b93")
    draw.text((408, 426), "Password", font=_font(14, True), fill="#43556d")
    draw.rounded_rectangle((408, 454, 872, 504), radius=9, fill="#fbfdff", outline="#c8d5e5", width=2)
    draw.text((424, 468), "••••••••••••", font=_font(16), fill="#677b93")
    draw.rounded_rectangle((408, 532, 872, 582), radius=9, fill="#2f6fed")
    draw.text((588, 545), "Log in", font=_font(17, True), fill="#ffffff")
    draw.text((408, 602), "Forgot password?  ·  Contact administrator", font=_font(13), fill="#6f89a8")
    draw.text((408, 688), "VulnLite local lab · page screenshot", font=_font(12), fill="#92a5ba")
    image.save(path)


def render_error(path: Path) -> None:
    image = Image.new("RGB", (1280, 800), "#f7f9fc")
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 1280, 66), fill="#ffffff")
    for i, color in enumerate(("#ff6b6b", "#f7c948", "#3ddc97")):
        draw.ellipse((24 + i * 24, 25, 38 + i * 24, 39), fill=color)
    draw.rounded_rectangle((160, 14, 920, 52), radius=12, fill="#f2f5fa")
    draw.text((180, 23), "http://127.0.0.1:8765/error", font=_font(15), fill="#65758a")
    draw.rounded_rectangle((82, 118, 1198, 710), radius=18, fill="#ffffff", outline="#e0e7f0", width=2)
    draw.rounded_rectangle((110, 150, 1170, 188), radius=7, fill="#fdecec")
    draw.text((128, 157), "PRODUCTION ERROR PAGE", font=_font(13, True), fill="#b43939")
    draw.text((110, 248), "500", font=_font(108, True), fill="#cf3d3d")
    draw.text((300, 274), "Internal Server Error", font=_font(34, True), fill="#25364c")
    draw.text((302, 328), "The server encountered an unexpected condition.", font=_font(17), fill="#71849a")
    draw.text((302, 360), "Exception: database connection failed", font=_font(15), fill="#9a5a5a")
    draw.rounded_rectangle((110, 434, 1170, 560), radius=10, fill="#f4f7fb")
    draw.text((132, 456), "Traceback (most recent call last):", font=_font(14), fill="#53677e")
    draw.text((132, 486), '  File "/srv/app/views.py", line 84, in checkout', font=_font(14), fill="#53677e")
    draw.text((132, 516), "    db.execute(query)  -> OperationalError", font=_font(14), fill="#9a5a5a")
    draw.rounded_rectangle((110, 598, 292, 640), radius=8, fill="#e9eef6")
    draw.text((136, 608), "Back to dashboard", font=_font(14, True), fill="#3d5775")
    draw.text((110, 676), "VulnLite local lab · page screenshot", font=_font(12), fill="#a6b5c6")
    image.save(path)


def add_demo_screenshots(result, target, screenshot_dir: Path) -> None:
    screenshot_dir.mkdir(parents=True, exist_ok=True)
    login_page = next((p for p in result.pages if p.has_password), None)
    error_page = next((p for p in result.pages if p.status >= 500), None)
    login_img = screenshot_dir / "login_demo.png"
    error_img = screenshot_dir / "error_demo.png"
    render_login(login_img)
    render_error(error_img)
    engine = ScanEngine(ScanOptions(), paths=AppPaths(DATA))
    if login_page:
        analysis = analyze_screenshot(
            login_img,
            page_url=login_page.url,
            status=login_page.status,
            title=login_page.title,
            has_password=True,
            input_count=2,
            error_hint=False,
        )
        record = ScreenshotRecord(
            page_url=login_page.url,
            image_path=str(login_img),
            label=analysis.label,
            label_text=analysis.label_text,
            confidence=analysis.confidence,
            reasons=analysis.reasons,
            features=analysis.features,
            annotated_path=analysis.annotated_path,
            fallback=False,
            browser="Local demo renderer",
            status=login_page.status,
            title=login_page.title,
        )
        result.screenshots.append(record)
        finding = engine._image_finding(target, login_page, record)
        if finding:
            result.findings.append(finding)
    if error_page:
        analysis = analyze_screenshot(
            error_img,
            page_url=error_page.url,
            status=error_page.status,
            title=error_page.title,
            has_password=False,
            input_count=0,
            error_hint=True,
        )
        record = ScreenshotRecord(
            page_url=error_page.url,
            image_path=str(error_img),
            label=analysis.label,
            label_text=analysis.label_text,
            confidence=analysis.confidence,
            reasons=analysis.reasons,
            features=analysis.features,
            annotated_path=analysis.annotated_path,
            fallback=False,
            browser="Local demo renderer",
            status=error_page.status,
            title=error_page.title,
        )
        result.screenshots.append(record)
        finding = engine._image_finding(target, error_page, record)
        if finding:
            result.findings.append(finding)
    apply_ml_and_aggregate(result, RiskModel.instance())
    result.findings.sort(key=lambda item: item.risk_score, reverse=True)


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    DATA.mkdir(parents=True)
    SHOTS.mkdir(parents=True, exist_ok=True)
    with LabServer() as lab:
        target = parse_target(lab.base_url)
        TargetStore(AppPaths(DATA)).save([target])
        options = ScanOptions(
            port_preset="custom",
            custom_ports=str(lab.port),
            crawl_depth=2,
            max_pages=12,
            max_screenshots=2,
            screenshots=False,
            timeout=4,
            rate_limit=0,
            auto_report=False,
        )
        engine = ScanEngine(
            options,
            paths=AppPaths(DATA),
            event_callback=lambda kind, data: None,
            cancel=threading.Event(),
            session_id=short_id("B"),
        )
        bundle = engine.scan([target])
        result = bundle.results[0]
        shot_dir = AppPaths(DATA).screenshots_dir / bundle.bundle_id / target.id
        add_demo_screenshots(result, target, shot_dir)
        ScanHistory(AppPaths(DATA)).save(bundle)
        print("findings:", [(f.risk_level, f.category, f.title) for f in result.findings])
        print("screenshots:", [(s.label, s.confidence) for s in result.screenshots])

        app = QApplication(sys.argv)
        for name in ("msyh.ttc", "msyhbd.ttc", "consola.ttf"):
            path = Path(r"C:\Windows\Fonts") / name
            if path.exists():
                QFontDatabase.addApplicationFont(str(path))
        app.setStyle("Fusion")
        app.setFont(QFont("Microsoft YaHei UI", 9))
        app.setStyleSheet(APP_QSS)
        app.setWindowIcon(app_icon())
        window = MainWindow(AppPaths(DATA))
        window.resize(1440, 920)
        window.show()
        for _ in range(10):
            app.processEvents()

        for key, filename in (
            ("overview", "overview.png"),
            ("targets", "targets.png"),
            ("scan", "scan.png"),
            ("reports", "reports.png"),
        ):
            window.navigate(key)
            for _ in range(6):
                app.processEvents()
            window.grab().save(str(SHOTS / filename))
            print("saved", filename)

        window.navigate("results")
        for _ in range(4):
            app.processEvents()
        table = window.page_results.table
        image_row = None
        for row in range(table.rowCount()):
            item = table.item(row, 1)
            if item:
                finding = next(
                    (f for f in window.page_results.findings if f.id == item.data(Qt.UserRole)),
                    None,
                )
                if finding and finding.category == "image" and "登录" in finding.title:
                    image_row = row
                    break
        if image_row is not None:
            table.selectRow(image_row)
            for _ in range(8):
                app.processEvents()
        window.grab().save(str(SHOTS / "results.png"))
        print("saved results.png, selected row", image_row)

        from vulnlite.ui.asset_dialog import AssetDialog

        dialog = AssetDialog(bundle, window)
        dialog.resize(1180, 760)
        dialog.tabs.setCurrentIndex(1)
        dialog.show()
        for _ in range(6):
            app.processEvents()
        dialog.grab().save(str(SHOTS / "assets.png"))
        dialog.close()
        print("saved assets.png")

        # Export both formats from the demo bundle and report product metrics.
        from vulnlite.report import ReportExporter

        md_path = OUT / "VulnLite_Demo_Report.md"
        txt_path = OUT / "VulnLite_Demo_Report.txt"
        ReportExporter(bundle).export(md_path, "md")
        ReportExporter(bundle).export(txt_path, "txt")
        print("reports:", md_path, md_path.stat().st_size, txt_path.stat().st_size)
        window.close()
        app.processEvents()


if __name__ == "__main__":
    main()
