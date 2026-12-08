"""Lightweight same-origin web crawler extracting pages, forms and params."""

from __future__ import annotations

import re
import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .http_client import (
    HttpClient,
    HttpResponse,
    RequestBudgetExceeded,
    ScopeViolation,
    normalize_url,
)
from .models import FormField, FormRecord, WebPage


STATIC_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov", ".wmv", ".pdf", ".zip", ".rar",
    ".7z", ".gz", ".tar", ".exe", ".msi", ".dmg", ".apk", ".iso",
}

SKIP_WORDS = {
    "logout", "signout", "sign-out", "logoff", "delete", "remove",
    "unsubscribe", "destroy", "cancel-order", "deactivate",
}

ERROR_HINTS = re.compile(
    r"(internal server error|stack trace|exception|traceback|"
    r"sql syntax|syntax error|fatal error|application error|"
    r"服务器错误|系统异常|错误详情|调试信息)",
    re.I,
)


@dataclass
class CrawlResult:
    pages: list[WebPage] = field(default_factory=list)
    forms: list[FormRecord] = field(default_factory=list)
    parameter_urls: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    visited_count: int = 0


def _url_key(url: str) -> str:
    parts = urlsplit(url)
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    return urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", query, "")
    )


def _has_query(url: str) -> bool:
    return bool(parse_qsl(urlsplit(url).query, keep_blank_values=True))


def _looks_static(path: str) -> bool:
    lower = path.lower()
    return any(lower.endswith(ext) for ext in STATIC_EXTENSIONS)


def _clean_title(text: str) -> str:
    return " ".join(text.split())[:180]


def _parse_forms(soup: BeautifulSoup, page_url: str, in_scope: Callable[[str], bool]) -> list[FormRecord]:
    forms: list[FormRecord] = []
    for node in soup.find_all("form"):
        raw_action = node.get("action") or page_url
        try:
            action = urljoin(page_url, raw_action)
        except ValueError:
            continue
        if not in_scope(action):
            continue
        method = (node.get("method") or "GET").upper()
        if method not in ("GET", "POST"):
            continue
        fields: list[FormField] = []
        has_password = False
        for field_node in node.find_all(["input", "select", "textarea"]):
            name = (field_node.get("name") or "").strip()
            if not name:
                continue
            field_type = (field_node.get("type") or "text").lower()
            if field_type == "password":
                has_password = True
            value = field_node.get("value")
            if value is None and field_node.name == "textarea":
                value = field_node.get_text(" ", strip=True)[:200]
            if value is None and field_node.name == "select":
                option = field_node.find("option")
                value = option.get("value", option.get_text(strip=True)) if option else ""
            fields.append(
                FormField(
                    name=name[:100],
                    field_type=field_type,
                    value=str(value or "")[:500],
                    placeholder=str(field_node.get("placeholder") or "")[:120],
                )
            )
        if len(fields) > 40:
            fields = fields[:40]
        forms.append(
            FormRecord(
                page_url=page_url,
                action=normalize_url(action),
                method=method,
                fields=fields,
                has_password=has_password,
            )
        )
    return forms


def _page_from_response(
    response: HttpResponse, depth: int, soup: BeautifulSoup, forms: list[FormRecord]
) -> WebPage:
    title_node = soup.find("title")
    title = _clean_title(title_node.get_text(" ", strip=True) if title_node else "")
    text = soup.get_text(" ", strip=True)[:4000]
    return WebPage(
        url=normalize_url(response.url),
        status=response.status,
        title=title,
        content_type=response.content_type,
        length=len(response.content),
        depth=depth,
        forms=forms,
        has_password=any(f.has_password for f in forms),
        server=response.headers.get("server", ""),
        error_hint=bool(ERROR_HINTS.search(text)) or response.status >= 500,
    )


class Crawler:
    def __init__(
        self,
        client: HttpClient,
        *,
        max_pages: int = 16,
        max_depth: int = 2,
        cancel: threading.Event | None = None,
    ):
        self.client = client
        self.max_pages = max(1, min(int(max_pages), 80))
        self.max_depth = max(0, min(int(max_depth), 5))
        self.cancel = cancel or threading.Event()

    def crawl(
        self,
        seeds: list[str],
        progress: Callable[[str, int, int], None] | None = None,
    ) -> CrawlResult:
        result = CrawlResult()
        queue: deque[tuple[str, int]] = deque()
        seen_pages: set[str] = set()
        recorded_pages: set[str] = set()
        seen_forms: set[tuple[str, str, tuple[str, ...]]] = set()
        parameter_urls: set[str] = set()

        for seed in seeds:
            if not seed:
                continue
            normalized = normalize_url(seed)
            if self.client.in_scope(normalized):
                key = _url_key(normalized)
                if key not in seen_pages:
                    queue.append((normalized, 0))
                    seen_pages.add(key)

        while queue and len(result.pages) < self.max_pages and not self.cancel.is_set():
            url, depth = queue.popleft()
            if _looks_static(urlsplit(url).path) or any(
                word in url.lower() for word in SKIP_WORDS
            ):
                continue
            try:
                response = self.client.get(url, max_bytes=1_400_000)
            except (RequestBudgetExceeded, ScopeViolation) as exc:
                result.errors.append(str(exc))
                break
            except Exception as exc:  # defensive: scanner must not die on one page
                result.errors.append(f"抓取失败 {url}：{exc}")
                continue
            result.visited_count += 1
            if progress:
                progress(response.url or url, len(result.pages), self.max_pages)
            if self.cancel.is_set():
                break
            if response.error or not response.is_html or response.status == 0:
                if response.error:
                    result.errors.append(f"{url}：{response.error}")
                continue
            if response.out_of_scope:
                continue

            final_url = normalize_url(response.url or url)
            final_key = _url_key(final_url)
            if final_key in recorded_pages:
                # e.g. /old -> 301 -> / while / was already crawled
                continue
            soup = BeautifulSoup(response.text[:900_000], "html.parser")
            forms = _parse_forms(soup, response.url or url, self.client.in_scope)
            page = _page_from_response(response, depth, soup, forms)
            result.pages.append(page)
            recorded_pages.add(final_key)

            for form in forms:
                form_key = (
                    form.action,
                    form.method,
                    tuple(f.name for f in form.fields),
                )
                if form_key not in seen_forms:
                    seen_forms.add(form_key)
                    result.forms.append(form)

            if depth >= self.max_depth or response.status >= 400:
                # Still retain the current page's parameters for injection tests.
                if _has_query(page.url):
                    parameter_urls.add(page.url)
                continue
            if _has_query(page.url):
                parameter_urls.add(page.url)

            link_count = 0
            for anchor in soup.find_all("a", href=True):
                if link_count >= 120:
                    break
                href = str(anchor.get("href") or "").strip()
                if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                    continue
                try:
                    target = urljoin(response.url or url, href)
                    parts = urlsplit(target)
                    if parts.scheme.lower() not in ("http", "https"):
                        continue
                    target = normalize_url(target)
                except ValueError:
                    continue
                if not self.client.in_scope(target):
                    continue
                if _looks_static(parts.path):
                    continue
                lower = target.lower()
                if any(word in lower for word in SKIP_WORDS):
                    continue
                if _has_query(target) and len(parameter_urls) < 250:
                    parameter_urls.add(target)
                link_count += 1
                key = _url_key(target)
                if key in seen_pages:
                    continue
                seen_pages.add(key)
                if len(seen_pages) < self.max_pages * 6:
                    queue.append((target, depth + 1))

        result.parameter_urls = sorted(parameter_urls)[:250]
        return result
