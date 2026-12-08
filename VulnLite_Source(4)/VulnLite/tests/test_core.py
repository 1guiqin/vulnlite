from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from PIL import Image, ImageDraw

from tests.mock_server import LabServer
from vulnlite.config import AppPaths
from vulnlite.dirsearch_scanner import dirsearch_available
from vulnlite.engine import ScanEngine
from vulnlite.http_client import HttpClient
from vulnlite.image_analysis import analyze_screenshot
from vulnlite.models import (
    Category,
    Finding,
    RiskLevel,
    ScanOptions,
    ScreenshotRecord,
    short_id,
)
from vulnlite.report import ReportExporter
from vulnlite.risk_model import RiskModel, apply_ml_and_aggregate
from vulnlite.screenshot import render_fallback
from vulnlite.storage import ScanHistory, TargetStore
from vulnlite.target_utils import (
    DuplicateTargetError,
    TargetValidationError,
    parse_ports,
    parse_target,
)


class TargetValidationTests(unittest.TestCase):
    def test_ip_domain_and_url(self):
        domain = parse_target("example.com")
        self.assertEqual(domain.host, "example.com")
        self.assertEqual(domain.scheme, "http")
        self.assertEqual(domain.port, 80)

        ip = parse_target("127.0.0.1:8000")
        self.assertEqual(ip.host, "127.0.0.1")
        self.assertEqual(ip.port, 8000)
        self.assertEqual(ip.target_type, "ip")

        url = parse_target("https://Example.COM:8443/a?b=1#frag")
        self.assertEqual(url.host, "example.com")
        self.assertEqual(url.port, 8443)
        self.assertEqual(url.path, "/a")
        self.assertEqual(url.query, "b=1")

        ipv6 = parse_target("[::1]:8080")
        self.assertEqual(ipv6.host, "::1")
        self.assertEqual(ipv6.port, 8080)
        self.assertIn("[::1]:8080", ipv6.url)

    def test_idn(self):
        target = parse_target("例子.测试")
        self.assertEqual(target.host, "xn--fsqu00a.xn--0zwm56d")

    def test_dedupe(self):
        first = parse_target("example.com")
        with self.assertRaises(DuplicateTargetError):
            parse_target("http://EXAMPLE.com/", [first])
        with self.assertRaises(DuplicateTargetError):
            parse_target("example.com/path", [parse_target("http://example.com/path/")])

    def test_invalid(self):
        for value in (
            "",
            "http://",
            "ftp://example.com",
            "bad host",
            "http://user:pass@example.com",
            "http://example.com:99999",
            "javascript:alert(1)",
            "http://example.com/%ZZ",
        ):
            with self.subTest(value=value):
                with self.assertRaises(TargetValidationError):
                    parse_target(value)

    def test_ports(self):
        self.assertEqual(parse_ports("443,80,8000-8002"), [80, 443, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            parse_ports("0")
        with self.assertRaises(ValueError):
            parse_ports("abc")


class ScopeTests(unittest.TestCase):
    def test_scope(self):
        client = HttpClient("example.com", {80})
        self.assertTrue(client.in_scope("http://example.com/a"))
        self.assertFalse(client.in_scope("http://evil.example/a"))
        self.assertFalse(client.in_scope("https://example.com/a"))
        self.assertFalse(client.in_scope("ftp://example.com/a"))
        client.close()


class ImageAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _login_image(self) -> Path:
        path = self.path / "login.png"
        image = Image.new("RGB", (1000, 720), "#eff4fb")
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle((320, 150, 700, 570), radius=18, fill="white", outline="#cfdae8", width=2)
        draw.text((360, 200), "Sign in to Console", fill="#17263d")
        draw.text((360, 260), "Username", fill="#53677e")
        draw.rectangle((360, 286, 660, 328), fill="#f9fbfe", outline="#cbd7e6", width=2)
        draw.text((360, 350), "Password", fill="#53677e")
        draw.rectangle((360, 376, 660, 418), fill="#f9fbfe", outline="#cbd7e6", width=2)
        draw.rectangle((360, 456, 660, 498), fill="#2f6fed")
        draw.text((478, 468), "Log in", fill="white")
        image.save(path)
        return path

    def _error_image(self) -> Path:
        path = self.path / "error.png"
        image = Image.new("RGB", (1000, 720), "#f7f9fc")
        draw = ImageDraw.Draw(image)
        draw.rectangle((80, 120, 920, 620), fill="white", outline="#e1e8f1", width=2)
        draw.text((110, 170), "500", fill="#cf3d3d")
        draw.text((260, 190), "Internal Server Error", fill="#25364c")
        draw.text((260, 240), "Exception: database connection failed", fill="#9a5a5a")
        image.save(path)
        return path

    def test_login_detection_and_annotation(self):
        path = self._login_image()
        result = analyze_screenshot(
            path,
            page_url="https://example.com/login",
            status=200,
            title="Console Login",
            has_password=True,
            input_count=2,
        )
        self.assertEqual(result.label, "login")
        self.assertGreaterEqual(result.confidence, 0.58)
        self.assertTrue(Path(result.annotated_path).is_file())
        self.assertIn("width", result.features)
        bbox = result.features["bbox"]
        self.assertLess(bbox[2] - bbox[0], 1000 * 0.82)

    def test_error_detection(self):
        path = self._error_image()
        result = analyze_screenshot(
            path,
            page_url="https://example.com/error",
            status=500,
            title="Internal Server Error",
            error_hint=True,
        )
        self.assertEqual(result.label, "error")
        self.assertGreaterEqual(result.confidence, 0.6)

    def test_fallback_render(self):
        path = self.path / "fallback.png"
        captured = render_fallback(
            "https://example.com/", "Example", 200, path, reason="test"
        )
        self.assertTrue(captured.fallback)
        self.assertTrue(path.is_file())
        analysis = analyze_screenshot(path, status=200, title="Example")
        self.assertIn(analysis.label, ("normal", "login", "error"))


class MLModelTests(unittest.TestCase):
    def _finding(self, category: str, severity: str, confidence: float) -> Finding:
        return Finding(
            id=short_id("F"),
            target_url="http://example.com",
            category=category,
            title="test",
            severity=severity,
            confidence=confidence,
            description="d",
            evidence="e",
        )

    def test_three_levels(self):
        model = RiskModel.instance()
        sqli = model.predict(self._finding(Category.SQLI, RiskLevel.HIGH.value, 0.95))
        login = model.predict(self._finding(Category.IMAGE, RiskLevel.LOW.value, 0.75))
        error = model.predict(self._finding(Category.IMAGE, RiskLevel.MEDIUM.value, 0.94))
        self.assertEqual(sqli.level, "high")
        self.assertEqual(login.level, "low")
        self.assertEqual(error.level, "medium")
        self.assertGreater(sqli.score, login.score)
        self.assertAlmostEqual(sum(sqli.probabilities.values()), 1.0, places=2)
        self.assertGreater(RiskModel.instance().info["train_accuracy"], 0.8)


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LabServer()
        cls.server.thread.start()
        cls.base_url = cls.server.base_url
        cls.tmp = tempfile.TemporaryDirectory()
        cls.paths = AppPaths(Path(cls.tmp.name) / "data").ensure()
        cls.target = parse_target(cls.base_url)
        TargetStore(cls.paths).save([cls.target])
        options = ScanOptions(
            port_preset="custom",
            custom_ports=str(cls.server.port),
            crawl_depth=2,
            max_pages=12,
            screenshots=False,
            timeout=4,
            rate_limit=0,
            max_requests=1000,
        )
        cls.events = []
        engine = ScanEngine(
            options,
            paths=cls.paths,
            event_callback=lambda kind, data: cls.events.append((kind, data)),
            cancel=threading.Event(),
        )
        cls.bundle = engine.scan([cls.target])
        cls.result = cls.bundle.results[0]

    @classmethod
    def tearDownClass(cls):
        cls.server.httpd.shutdown()
        cls.server.httpd.server_close()
        cls.tmp.cleanup()

    def test_ports(self):
        self.assertTrue(any(port.port == self.server.port for port in self.result.ports))
        self.assertEqual(self.result.open_ports, 1)

    def test_crawler_dedupe_and_forms(self):
        urls = [page.url for page in self.result.pages]
        self.assertEqual(len(urls), len(set(urls)))
        self.assertTrue(any("/search?q=hello" in url for url in urls))
        self.assertTrue(any("/login.php" in url for url in urls))
        self.assertTrue(any(page.has_password for page in self.result.pages))
        self.assertTrue(
            any(
                form.action.rstrip("/").endswith("/search")
                for page in self.result.pages
                for form in page.forms
            )
        )
        self.assertTrue(any("q=hello" in url for url in self.result.parameter_urls))

    def test_directories(self):
        statuses = {item.path: item.status for item in self.result.directories}
        self.assertEqual(statuses.get("/backup"), 200)
        self.assertEqual(statuses.get("/admin"), 403)
        self.assertEqual(statuses.get("/old"), 301)
        self.assertEqual(statuses.get("/solr/"), 404)
        self.assertGreaterEqual(len(self.result.directories), 100)
        self.assertEqual(self.result.metadata.get("directory_found"), 7)
        self.assertTrue(
            any(item.status == 404 for item in self.result.directories)
        )
        self.assertTrue(dirsearch_available())
        self.assertTrue(
            str(self.result.metadata.get("directory_engine", "")).startswith("dirsearch")
        )

    def test_findings(self):
        categories = {finding.category for finding in self.result.findings}
        self.assertIn(Category.SQLI, categories)
        self.assertIn(Category.XSS, categories)
        self.assertIn(Category.DIRECTORY, categories)
        sqli = next(f for f in self.result.findings if f.category == Category.SQLI)
        self.assertEqual(sqli.risk_level, "high")
        self.assertGreater(sqli.confidence, 0.8)
        self.assertIn("MySQL", sqli.title)
        self.assertEqual(self.result.risk_level, "high")
        self.assertTrue(any(f.risk_level == "medium" for f in self.result.findings))

    def test_events_and_limits(self):
        kinds = [kind for kind, _ in self.events]
        for kind in ("scan_start", "target_start", "stage", "progress", "finding", "done"):
            self.assertIn(kind, kinds)
        self.assertGreater(self.result.request_count, 40)
        self.assertLessEqual(self.result.request_count, 1000)

    def test_history_roundtrip(self):
        history = ScanHistory(self.paths)
        path = history.save(self.bundle)
        self.assertTrue(path.is_file())
        loaded = history.load(self.bundle.bundle_id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.total_findings, self.bundle.total_findings)
        self.assertEqual(loaded.results[0].target.url, self.target.url)
        self.assertTrue(history.list())

    def test_reports(self):
        exporter = ReportExporter(self.bundle)
        md = exporter.export(self.paths.reports_dir / "report.md", "md")
        txt = exporter.export(self.paths.reports_dir / "report.txt", "txt")
        self.assertTrue(md.is_file())
        self.assertTrue(txt.is_file())
        text = md.read_text(encoding="utf-8")
        self.assertIn("VulnLite 自动化漏洞扫描报告", text)
        self.assertIn("SQL 注入", text)
        self.assertIn("高危", text)
        self.assertIn("目录", text)
        self.assertIn("dirsearch", text)
        self.assertIn("全部测试路径", text)
        self.assertIn("404", text)
        self.assertIn("**高危**", text)
        self.assertNotIn("🔴", text)
        self.assertIn("VulnLite", txt.read_text(encoding="utf-8"))
        self.assertGreater(md.stat().st_size, 1000)

    def test_two_web_bases_directory_merge(self):
        """Regression: scan() returns a report, not an iterable of results."""
        options = ScanOptions.from_dict(self.bundle.options)
        options.screenshots = False
        options.rate_limit = 0
        with tempfile.TemporaryDirectory() as temp:
            paths = AppPaths(Path(temp) / "data").ensure()
            with patch.object(
                ScanEngine,
                "_web_bases",
                return_value=[self.base_url + "/", self.base_url + "/"],
            ):
                bundle = ScanEngine(options, paths=paths).scan([self.target])
        result = bundle.results[0]
        self.assertGreaterEqual(len(result.directories), 100)
        self.assertEqual(result.metadata.get("directory_found"), 7)
        self.assertFalse(
            any("not iterable" in error for error in result.errors)
        )

    def test_report_with_screenshot_asset(self):
        bundle = self.bundle
        result = bundle.results[0]
        image_path = self.paths.screenshots_dir / "asset_test.png"
        image = Image.new("RGB", (320, 200), "#ffffff")
        draw = ImageDraw.Draw(image)
        draw.text((20, 20), "evidence", fill="#111111")
        image.save(image_path)
        record = ScreenshotRecord(
            page_url=self.target.url,
            image_path=str(image_path),
            label="login",
            label_text="疑似登录页面",
            confidence=0.8,
            annotated_path="",
        )
        original = list(result.screenshots)
        result.screenshots.append(record)
        try:
            path = ReportExporter(bundle).export(
                self.paths.reports_dir / "with_image.md", "md"
            )
            assets = path.parent / f"{path.stem}_assets"
            self.assertTrue(assets.is_dir())
            self.assertTrue(any(assets.iterdir()))
            self.assertIn("_assets", path.read_text(encoding="utf-8"))
        finally:
            result.screenshots = original


if __name__ == "__main__":
    unittest.main()
