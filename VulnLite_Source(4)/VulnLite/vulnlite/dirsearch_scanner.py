"""dirsearch-powered directory discovery.

This adapter uses dirsearch's official programmatic Fuzzer API instead of
reimplementing its request loop. It keeps VulnLite's scope checks, result
normalization, soft-404 suppression and UI/report data model.

dirsearch: https://github.com/maurosoria/dirsearch (GPL-2.0)
"""

from __future__ import annotations

import html
import re
import threading
from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError, version
from typing import Callable

from .directory import DirectoryEntry, _root_of, _title, load_dictionary
from .http_client import HttpClient, RequestBudgetExceeded
from .models import DirectoryResult


INTERESTING_STATUS = {200, 201, 204, 301, 302, 307, 308, 401, 403}
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0 Safari/537.36 VulnLite/1.0 dirsearch-adapter"
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _package_version() -> str:
    try:
        return version("dirsearch")
    except PackageNotFoundError:
        return "0.5.0"


DIRSEARCH_VERSION = _package_version()

try:  # Import lazily at module load so the UI can show availability.
    from dirsearch import DirsearchFuzzer, FuzzerConfig  # type: ignore

    DIRSEARCH_AVAILABLE = True
except Exception as _import_error:  # pragma: no cover - environment dependent
    DirsearchFuzzer = None  # type: ignore[assignment]
    FuzzerConfig = None  # type: ignore[assignment]
    DIRSEARCH_AVAILABLE = False
    DIRSEARCH_IMPORT_ERROR = str(_import_error)
else:
    DIRSEARCH_IMPORT_ERROR = ""


class DirsearchUnavailable(RuntimeError):
    pass


class _Cancelled(RuntimeError):
    pass


@dataclass
class DirsearchScanReport:
    directories: list[DirectoryResult] = field(default_factory=list)
    tested: int = 0
    engine: str = f"dirsearch {DIRSEARCH_VERSION}"
    errors: list[str] = field(default_factory=list)


def _body_title(body: bytes) -> str:
    text = body.decode("utf-8", "replace")[:100_000]
    match = _TITLE_RE.search(text)
    if not match:
        return ""
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", match.group(1))).split())[:120]


def _normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text)[:80_000]


class DirsearchScanner:
    """Run dirsearch's Fuzzer against one already-authorized web root."""

    def __init__(
        self,
        client: HttpClient,
        *,
        cancel: threading.Event | None = None,
        timeout: float = 8.0,
        max_paths: int = 140,
        user_agent: str = DEFAULT_UA,
    ):
        if not DIRSEARCH_AVAILABLE:
            raise DirsearchUnavailable(
                "未安装 dirsearch 或导入失败："
                + (DIRSEARCH_IMPORT_ERROR or "请执行 pip install dirsearch")
            )
        self.client = client
        self.cancel = cancel or threading.Event()
        self.timeout = max(1.0, float(timeout))
        self.max_paths = max(10, min(int(max_paths), 300))
        self.user_agent = user_agent

    def scan(
        self,
        base_url: str,
        progress: Callable[[int, int], None] | None = None,
    ) -> DirsearchScanReport:
        root = _root_of(base_url).rstrip("/") + "/"
        entries = load_dictionary()[: self.max_paths]
        by_path = {"/" + entry.path.lstrip("/"): entry for entry in entries}
        words = [entry.path.lstrip("/") for entry in entries]
        report = DirsearchScanReport(tested=len(words))
        if not words:
            return report

        baseline_url = f"{root}vulnlite-dirsearch-{threading.get_ident()}-404"
        baseline = None
        try:
            baseline = self.client.get(
                baseline_url,
                allow_redirects=False,
                max_bytes=160_000,
            )
        except RequestBudgetExceeded as exc:
            report.errors.append(str(exc))
        baseline_title = _title(baseline.text) if baseline else ""
        baseline_text = _normalize_text(baseline.text) if baseline else ""
        baseline_len = len(baseline.content) if baseline else 0

        completed = 0

        def tick() -> None:
            nonlocal completed
            if self.cancel.is_set():
                raise _Cancelled("用户取消目录探测")
            completed += 1
            if progress:
                progress(min(completed, len(words)), len(words))

        def on_result(result) -> None:
            tick()
            entry = by_path.get("/" + result.path.lstrip("/"))
            if entry is None:
                entry = by_path.get("/" + result.path.strip("/")) or DirectoryEntry(
                    "/" + result.path.lstrip("/"), "目录索引", "low"
                )
            status = int(result.status)
            title = _body_title(result.body)
            soft_404 = False
            if status == 200 and baseline and baseline.status == 200:
                same_length = abs(int(result.length) - baseline_len) <= 48
                same_title = title == baseline_title
                result_text = _normalize_text(
                    result.body.decode("utf-8", "replace")
                )
                same_body = bool(
                    baseline_text and result_text[:4000] == baseline_text[:4000]
                )
                soft_404 = (same_length and (same_title or same_body)) or (
                    int(result.length) < 40 and baseline_len < 40 and same_title
                )
            if soft_404:
                # Keep the row so the UI/report can list every tested path,
                # but do not count it as a real hit or create a finding.
                report.directories.append(
                    DirectoryResult(
                        path="/" + result.path.lstrip("/"),
                        url=result.url,
                        status=status,
                        length=int(result.length),
                        redirect=result.redirect or "",
                        title=title,
                        category=entry.category,
                        confidence=0.05,
                        note="疑似 soft-404，未计入命中",
                    )
                )
                return

            confidence = {
                200: 0.92,
                201: 0.85,
                204: 0.45,
                301: 0.66,
                302: 0.52,
                307: 0.52,
                308: 0.52,
                401: 0.72,
                403: 0.78,
            }.get(status, 0.08)
            note = ""
            if status == 404:
                confidence = 0.03
                note = "未发现（HTTP 404）"
            elif status >= 500:
                confidence = 0.15
                note = "服务器错误"
            elif status not in INTERESTING_STATUS:
                note = f"已请求（HTTP {status}）"
            if baseline and baseline.status == 403 and status == 403:
                confidence = 0.28
                note = "通配 403，需人工确认"
            if status in (301, 302, 307, 308):
                confidence = 0.48 if result.redirect else 0.35
                note = "重定向"
            if entry.interest == "high" and status == 200:
                confidence = min(0.98, confidence + 0.04)
            report.directories.append(
                DirectoryResult(
                    path="/" + result.path.lstrip("/"),
                    url=result.url,
                    status=status,
                    length=int(result.length),
                    redirect=result.redirect or "",
                    title=title,
                    category=entry.category,
                    confidence=confidence,
                    note=note,
                )
            )

        def on_not_found(result) -> None:
            tick()

        def on_error(error: Exception) -> None:
            if len(report.errors) < 10:
                report.errors.append(str(error))

        config = FuzzerConfig(
            url=root,
            wordlist=words,
            # Empty include/exclude means dirsearch reports every response,
            # including 404, so the UI can list all 108 tested paths.
            include_status_codes=frozenset(),
            exclude_status_codes=frozenset(),
            timeout=self.timeout,
            follow_redirects=False,
            verify_tls=False,
            user_agent=self.user_agent,
            headers={"Accept": "*/*"},
            raise_on_error=False,
        )
        try:
            DirsearchFuzzer(
                config,
                on_result=on_result,
                on_not_found=on_not_found,
                on_error=on_error,
            ).run()
        except _Cancelled:
            report.errors.append("目录探测已取消")
        except Exception as exc:
            report.errors.append(f"dirsearch 运行失败：{exc}")
        finally:
            self.client.request_count += len(words) + 1
        report.directories.sort(key=lambda item: (item.status, item.path))
        return report


def dirsearch_available() -> bool:
    return DIRSEARCH_AVAILABLE


def dirsearch_label() -> str:
    return f"dirsearch {DIRSEARCH_VERSION}" if DIRSEARCH_AVAILABLE else "dirsearch 不可用"
