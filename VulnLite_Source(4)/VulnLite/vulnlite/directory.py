"""Read-only directory/content discovery with soft-404 suppression."""

from __future__ import annotations

import re
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

from .config import resource_path
from .http_client import HttpClient, RequestBudgetExceeded
from .models import DirectoryResult


INTERESTING_STATUS = {200, 201, 204, 301, 302, 307, 308, 401, 403}

FALLBACK_PATHS = [
    ("/admin", "管理后台", "high"),
    ("/backup", "备份文件", "high"),
    ("/login.php", "登录入口", "high"),
    ("/.env", "敏感文件", "high"),
    ("/.git/HEAD", "敏感文件", "high"),
    ("/phpinfo.php", "调试信息", "high"),
    ("/api", "API 接口", "low"),
    ("/robots.txt", "常见文件", "low"),
    ("/uploads/", "目录索引", "low"),
    ("/config.php", "敏感文件", "high"),
]

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


@dataclass
class DirectoryEntry:
    path: str
    category: str
    interest: str


def load_dictionary() -> list[DirectoryEntry]:
    path = resource_path("resources/dirs.txt")
    entries: list[DirectoryEntry] = []
    if path.is_file():
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = [part.strip() for part in line.split("|")]
                if len(parts) < 3:
                    continue
                if not parts[0].startswith("/"):
                    continue
                entries.append(DirectoryEntry(parts[0], parts[1], parts[2]))
        except OSError:
            entries = []
    if not entries:
        entries = [DirectoryEntry(*row) for row in FALLBACK_PATHS]
    deduped: dict[str, DirectoryEntry] = {}
    for entry in entries:
        deduped.setdefault(entry.path, entry)
    return list(deduped.values())


def _title(text: str) -> str:
    match = _TITLE_RE.search(text[:100_000])
    if not match:
        return ""
    return " ".join(re.sub(r"<[^>]+>", " ", match.group(1)).split())[:120]


def _root_of(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def _normalize_location(base: str, location: str) -> str:
    if not location:
        return ""
    return urljoin(base, location)


@dataclass
class _Candidate:
    entry: DirectoryEntry
    url: str


class DirectoryScanner:
    def __init__(
        self,
        client: HttpClient,
        *,
        workers: int = 8,
        cancel: threading.Event | None = None,
        max_paths: int = 140,
    ):
        self.client = client
        self.workers = max(1, min(int(workers), 16))
        self.cancel = cancel or threading.Event()
        self.max_paths = max(10, min(int(max_paths), 300))
        self.dictionary = load_dictionary()

    def scan(
        self,
        base_url: str,
        progress: Callable[[int, int], None] | None = None,
    ) -> list[DirectoryResult]:
        root = _root_of(base_url)
        entries = self.dictionary[: self.max_paths]
        wildcard = self._wildcard_probe(root)
        results: list[DirectoryResult] = []
        completed = 0

        def check(entry: DirectoryEntry) -> DirectoryResult | None:
            if self.cancel.is_set():
                return None
            url = root.rstrip("/") + entry.path
            try:
                response = self.client.get(
                    url,
                    allow_redirects=False,
                    max_bytes=450_000,
                )
            except RequestBudgetExceeded:
                return None
            except Exception:
                return None
            if response.status not in INTERESTING_STATUS:
                return None
            body_title = _title(response.text)
            length = len(response.content)
            location = response.headers.get("location", "")
            if response.status == 200 and wildcard and wildcard[0] == 200:
                base_len, base_title = wildcard[1], wildcard[2]
                if abs(length - base_len) <= 48 and body_title == base_title:
                    return None
                if length < 40 and base_len < 40 and body_title == base_title:
                    return None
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
            }.get(response.status, 0.4)
            note = ""
            if wildcard and wildcard[0] == 403 and response.status == 403:
                confidence = 0.28
                note = "通配 403，需人工确认"
            if response.status in (301, 302, 307, 308):
                confidence = 0.48 if location else 0.35
                note = "重定向"
            if entry.interest == "high" and response.status == 200:
                confidence = min(0.98, confidence + 0.04)
            return DirectoryResult(
                path=entry.path,
                url=url,
                status=response.status,
                length=length,
                redirect=_normalize_location(url, location),
                title=body_title,
                category=entry.category,
                confidence=confidence,
                note=note,
            )

        candidates = entries
        with ThreadPoolExecutor(
            max_workers=self.workers, thread_name_prefix="vl-dir"
        ) as pool:
            futures = {pool.submit(check, entry): entry for entry in candidates}
            for future in as_completed(futures):
                completed += 1
                if progress:
                    progress(completed, len(candidates))
                if self.cancel.is_set():
                    for pending in futures:
                        pending.cancel()
                    break
                try:
                    item = future.result()
                except Exception:
                    item = None
                if item is not None:
                    results.append(item)
        results.sort(key=lambda item: (item.status, item.path))
        return results

    def _wildcard_probe(self, root: str) -> tuple[int, int, str] | None:
        probe = f"{root.rstrip('/')}/vulnlite-{uuid.uuid4().hex[:12]}"
        try:
            response = self.client.get(probe, allow_redirects=False, max_bytes=120_000)
        except Exception:
            return None
        if response.status not in INTERESTING_STATUS:
            return None
        return response.status, len(response.content), _title(response.text)
