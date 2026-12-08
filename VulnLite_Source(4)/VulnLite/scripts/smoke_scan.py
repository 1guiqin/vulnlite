from __future__ import annotations

import tempfile
from pathlib import Path
import sys
import threading

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests.mock_server import LabServer
from vulnlite.config import AppPaths
from vulnlite.engine import ScanEngine
from vulnlite.models import ScanOptions
from vulnlite.target_utils import parse_target


with LabServer() as lab:
    target = parse_target(lab.base_url)
    options = ScanOptions(
        port_preset="custom",
        custom_ports=str(lab.port),
        crawl_depth=2,
        max_pages=10,
        max_screenshots=2,
        timeout=4,
        rate_limit=0,
        max_requests=800,
    )
    paths = AppPaths(Path(tempfile.mkdtemp(prefix="vulnlite-smoke-")))
    events = []
    engine = ScanEngine(
        options,
        paths=paths,
        event_callback=lambda kind, data: events.append((kind, data)),
        cancel=threading.Event(),
    )
    bundle = engine.scan([target])
    result = bundle.results[0]
    print("target", result.target.url)
    print("ports", [(p.port, p.service) for p in result.ports])
    print("pages", [(p.url, p.status, p.title) for p in result.pages])
    print("dirs", [(d.path, d.status) for d in result.directories])
    print("param urls", result.parameter_urls)
    print("requests", result.request_count)
    print("errors", result.errors)
    print("ml", bundle.model_info["train_accuracy"], bundle.risk_level, result.risk_score)
    for finding in result.findings:
        print(
            "FINDING",
            finding.risk_level,
            finding.category,
            finding.title,
            round(finding.confidence, 2),
            finding.url,
        )
    print("screenshots", [(s.label, s.confidence, s.fallback) for s in result.screenshots])
    print("events", len(events))
    print("paths", paths.root)
