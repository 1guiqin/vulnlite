"""Domain models shared by the scanner engine and the desktop UI."""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


# ---------------------------------------------------------------------------
# Labels and enums
# ---------------------------------------------------------------------------


class TargetType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"


TARGET_TYPE_LABELS = {
    TargetType.IP.value: "IP 地址",
    TargetType.DOMAIN.value: "域名",
    TargetType.URL.value: "URL",
}


class RiskLevel(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


RISK_LABELS = {
    RiskLevel.HIGH.value: "高危",
    RiskLevel.MEDIUM.value: "中危",
    RiskLevel.LOW.value: "低危",
    RiskLevel.INFO.value: "信息",
}

RISK_ORDER = {
    RiskLevel.HIGH.value: 3,
    RiskLevel.MEDIUM.value: 2,
    RiskLevel.LOW.value: 1,
    RiskLevel.INFO.value: 0,
}


class Category:
    PORT = "port"
    CRAWL = "crawl"
    DIRECTORY = "directory"
    SQLI = "sqli"
    XSS = "xss"
    IMAGE = "image"


CATEGORY_LABELS = {
    Category.PORT: "端口暴露",
    Category.CRAWL: "Web 资产",
    Category.DIRECTORY: "目录发现",
    Category.SQLI: "SQL 注入",
    Category.XSS: "XSS",
    Category.IMAGE: "图像识别",
}


SEVERITY_SCORE = {
    RiskLevel.HIGH.value: 0.92,
    RiskLevel.MEDIUM.value: 0.62,
    RiskLevel.LOW.value: 0.31,
    RiskLevel.INFO.value: 0.10,
}

CATEGORY_RISK = {
    Category.SQLI: 0.95,
    Category.XSS: 0.82,
    Category.PORT: 0.64,
    Category.DIRECTORY: 0.52,
    Category.IMAGE: 0.34,
    Category.CRAWL: 0.20,
}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def short_id(prefix: str = "") -> str:
    value = uuid.uuid4().hex[:10]
    return f"{prefix}-{value}" if prefix else value


def risk_label(level: str) -> str:
    return RISK_LABELS.get(level, level)


# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------


@dataclass
class Target:
    id: str
    raw: str
    target_type: str
    scheme: str
    host: str
    port: int
    path: str = "/"
    query: str = ""
    created_at: str = field(default_factory=now_iso)

    @property
    def netloc(self) -> str:
        host = self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        default = (self.scheme == "http" and self.port == 80) or (
            self.scheme == "https" and self.port == 443
        )
        return host if default else f"{host}:{self.port}"

    @property
    def url(self) -> str:
        path = self.path or "/"
        if not path.startswith("/"):
            path = "/" + path
        suffix = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{self.netloc}{path}{suffix}"

    @property
    def root_url(self) -> str:
        return f"{self.scheme}://{self.netloc}/"

    @property
    def host_display(self) -> str:
        return f"{self.host}:{self.port}" if self.port not in (80, 443) else self.host

    @property
    def canonical(self) -> str:
        """Dedupe key: same host/port/path = same scan target."""
        path = (self.path or "/").rstrip("/") or "/"
        return f"{self.host.lower()}|{self.port}|{path}|{self.query}"

    @property
    def type_label(self) -> str:
        return TARGET_TYPE_LABELS.get(self.target_type, self.target_type)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Target":
        return cls(
            id=str(data.get("id") or short_id("T")),
            raw=str(data.get("raw") or data.get("url") or ""),
            target_type=str(data.get("target_type") or TargetType.URL.value),
            scheme=str(data.get("scheme") or "http"),
            host=str(data.get("host") or ""),
            port=int(data.get("port") or 80),
            path=str(data.get("path") or "/"),
            query=str(data.get("query") or ""),
            created_at=str(data.get("created_at") or now_iso()),
        )


# ---------------------------------------------------------------------------
# Scan configuration
# ---------------------------------------------------------------------------


@dataclass
class ScanOptions:
    scan_ports: bool = True
    port_preset: str = "common"
    custom_ports: str = ""
    crawl: bool = True
    crawl_depth: int = 2
    max_pages: int = 16
    dir_brute: bool = True
    sqli: bool = True
    xss: bool = True
    screenshots: bool = True
    max_screenshots: int = 4
    allow_post_forms: bool = False
    timeout: float = 8.0
    threads: int = 48
    max_requests: int = 1200
    rate_limit: float = 0.03
    auto_report: bool = False
    report_format: str = "md"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "ScanOptions":
        data = data or {}
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


# ---------------------------------------------------------------------------
# Evidence records
# ---------------------------------------------------------------------------


@dataclass
class PortResult:
    port: int
    state: str = "open"
    service: str = "unknown"
    banner: str = ""
    latency_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PortResult":
        return cls(
            port=int(data.get("port", 0)),
            state=str(data.get("state", "open")),
            service=str(data.get("service", "unknown")),
            banner=str(data.get("banner", "")),
            latency_ms=int(data.get("latency_ms", 0)),
        )


@dataclass
class FormField:
    name: str
    field_type: str = "text"
    value: str = ""
    placeholder: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FormRecord:
    page_url: str
    action: str
    method: str = "GET"
    fields: list[FormField] = field(default_factory=list)
    has_password: bool = False

    @property
    def input_names(self) -> list[str]:
        return [f.name for f in self.fields if f.name]

    def to_dict(self) -> dict[str, Any]:
        return {
            "page_url": self.page_url,
            "action": self.action,
            "method": self.method,
            "fields": [f.to_dict() for f in self.fields],
            "has_password": self.has_password,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FormRecord":
        return cls(
            page_url=str(data.get("page_url", "")),
            action=str(data.get("action", "")),
            method=str(data.get("method", "GET")).upper(),
            fields=[
                FormField(
                    name=str(f.get("name", "")),
                    field_type=str(f.get("field_type", f.get("type", "text"))),
                    value=str(f.get("value", "")),
                    placeholder=str(f.get("placeholder", "")),
                )
                for f in (data.get("fields") or [])
                if isinstance(f, dict)
            ],
            has_password=bool(data.get("has_password")),
        )


@dataclass
class WebPage:
    url: str
    status: int
    title: str = ""
    content_type: str = ""
    length: int = 0
    depth: int = 0
    forms: list[FormRecord] = field(default_factory=list)
    has_password: bool = False
    server: str = ""
    error_hint: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status": self.status,
            "title": self.title,
            "content_type": self.content_type,
            "length": self.length,
            "depth": self.depth,
            "forms": [f.to_dict() for f in self.forms],
            "has_password": self.has_password,
            "server": self.server,
            "error_hint": self.error_hint,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WebPage":
        return cls(
            url=str(data.get("url", "")),
            status=int(data.get("status", 0)),
            title=str(data.get("title", "")),
            content_type=str(data.get("content_type", "")),
            length=int(data.get("length", 0)),
            depth=int(data.get("depth", 0)),
            forms=[FormRecord.from_dict(f) for f in (data.get("forms") or [])],
            has_password=bool(data.get("has_password")),
            server=str(data.get("server", "")),
            error_hint=bool(data.get("error_hint")),
        )


@dataclass
class DirectoryResult:
    path: str
    url: str
    status: int
    length: int = 0
    redirect: str = ""
    title: str = ""
    category: str = ""
    confidence: float = 0.6
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DirectoryResult":
        return cls(
            path=str(data.get("path", "")),
            url=str(data.get("url", "")),
            status=int(data.get("status", 0)),
            length=int(data.get("length", 0)),
            redirect=str(data.get("redirect", "")),
            title=str(data.get("title", "")),
            category=str(data.get("category", "")),
            confidence=float(data.get("confidence", 0.6)),
            note=str(data.get("note", "")),
        )


@dataclass
class Finding:
    id: str
    target_url: str
    category: str
    title: str
    severity: str
    confidence: float
    description: str
    evidence: str = ""
    recommendation: str = ""
    url: str = ""
    risk_level: str = RiskLevel.INFO.value
    risk_score: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=now_iso)

    @property
    def severity_label(self) -> str:
        return risk_label(self.severity)

    @property
    def risk_label(self) -> str:
        return risk_label(self.risk_level)

    @property
    def category_label(self) -> str:
        return CATEGORY_LABELS.get(self.category, self.category)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            id=str(data.get("id") or short_id("F")),
            target_url=str(data.get("target_url", "")),
            category=str(data.get("category", "")),
            title=str(data.get("title", "")),
            severity=str(data.get("severity", RiskLevel.INFO.value)),
            confidence=float(data.get("confidence", 0.5)),
            description=str(data.get("description", "")),
            evidence=str(data.get("evidence", "")),
            recommendation=str(data.get("recommendation", "")),
            url=str(data.get("url", "")),
            risk_level=str(data.get("risk_level", RiskLevel.INFO.value)),
            risk_score=float(data.get("risk_score", 0.0)),
            metadata=dict(data.get("metadata") or {}),
            created_at=str(data.get("created_at") or now_iso()),
        )


@dataclass
class ScreenshotRecord:
    page_url: str
    image_path: str
    label: str = "normal"
    label_text: str = "普通页面"
    confidence: float = 0.0
    reasons: list[str] = field(default_factory=list)
    features: dict[str, Any] = field(default_factory=dict)
    annotated_path: str = ""
    fallback: bool = False
    browser: str = ""
    status: int = 0
    title: str = ""
    captured_at: str = field(default_factory=now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScreenshotRecord":
        return cls(
            page_url=str(data.get("page_url", "")),
            image_path=str(data.get("image_path", "")),
            label=str(data.get("label", "normal")),
            label_text=str(data.get("label_text", "普通页面")),
            confidence=float(data.get("confidence", 0.0)),
            reasons=list(data.get("reasons") or []),
            features=dict(data.get("features") or {}),
            annotated_path=str(data.get("annotated_path", "")),
            fallback=bool(data.get("fallback")),
            browser=str(data.get("browser", "")),
            status=int(data.get("status", 0)),
            title=str(data.get("title", "")),
            captured_at=str(data.get("captured_at") or now_iso()),
        )


# ---------------------------------------------------------------------------
# Scan results
# ---------------------------------------------------------------------------


@dataclass
class ScanResult:
    target: Target
    scan_id: str = field(default_factory=lambda: short_id("S"))
    started_at: str = field(default_factory=now_iso)
    finished_at: str = ""
    ports: list[PortResult] = field(default_factory=list)
    pages: list[WebPage] = field(default_factory=list)
    directories: list[DirectoryResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    screenshots: list[ScreenshotRecord] = field(default_factory=list)
    parameter_urls: list[str] = field(default_factory=list)
    request_count: int = 0
    risk_score: float = 0.0
    risk_level: str = RiskLevel.INFO.value
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.risk_level == RiskLevel.HIGH.value)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.risk_level == RiskLevel.MEDIUM.value)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.risk_level == RiskLevel.LOW.value)

    @property
    def open_ports(self) -> int:
        return sum(1 for p in self.ports if p.state == "open")

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target.to_dict(),
            "scan_id": self.scan_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "ports": [p.to_dict() for p in self.ports],
            "pages": [p.to_dict() for p in self.pages],
            "directories": [d.to_dict() for d in self.directories],
            "findings": [f.to_dict() for f in self.findings],
            "screenshots": [s.to_dict() for s in self.screenshots],
            "parameter_urls": list(self.parameter_urls),
            "request_count": self.request_count,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "errors": list(self.errors),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanResult":
        return cls(
            target=Target.from_dict(data.get("target") or {}),
            scan_id=str(data.get("scan_id") or short_id("S")),
            started_at=str(data.get("started_at") or now_iso()),
            finished_at=str(data.get("finished_at") or ""),
            ports=[PortResult.from_dict(p) for p in (data.get("ports") or [])],
            pages=[WebPage.from_dict(p) for p in (data.get("pages") or [])],
            directories=[
                DirectoryResult.from_dict(d) for d in (data.get("directories") or [])
            ],
            findings=[Finding.from_dict(f) for f in (data.get("findings") or [])],
            screenshots=[
                ScreenshotRecord.from_dict(s) for s in (data.get("screenshots") or [])
            ],
            parameter_urls=list(data.get("parameter_urls") or []),
            request_count=int(data.get("request_count") or 0),
            risk_score=float(data.get("risk_score") or 0.0),
            risk_level=str(data.get("risk_level") or RiskLevel.INFO.value),
            errors=list(data.get("errors") or []),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass
class ScanBundle:
    bundle_id: str
    started_at: str
    finished_at: str
    results: list[ScanResult]
    options: dict[str, Any] = field(default_factory=dict)
    model_info: dict[str, Any] = field(default_factory=dict)

    @property
    def total_findings(self) -> int:
        return sum(len(r.findings) for r in self.results)

    @property
    def high_count(self) -> int:
        return sum(r.high_count for r in self.results)

    @property
    def medium_count(self) -> int:
        return sum(r.medium_count for r in self.results)

    @property
    def low_count(self) -> int:
        return sum(r.low_count for r in self.results)

    @property
    def targets(self) -> list[Target]:
        return [r.target for r in self.results]

    @property
    def risk_score(self) -> float:
        if not self.results:
            return 0.0
        return max(r.risk_score for r in self.results)

    @property
    def risk_level(self) -> str:
        if not self.results:
            return RiskLevel.INFO.value
        best = max(
            self.results,
            key=lambda r: RISK_ORDER.get(r.risk_level, 0),
        )
        return best.risk_level

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "results": [r.to_dict() for r in self.results],
            "options": dict(self.options),
            "model_info": dict(self.model_info),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanBundle":
        return cls(
            bundle_id=str(data.get("bundle_id") or short_id("B")),
            started_at=str(data.get("started_at") or now_iso()),
            finished_at=str(data.get("finished_at") or ""),
            results=[ScanResult.from_dict(r) for r in (data.get("results") or [])],
            options=dict(data.get("options") or {}),
            model_info=dict(data.get("model_info") or {}),
        )
