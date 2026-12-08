"""Scope-aware HTTP client used by every web scanner module."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
import urllib3

from .config import DEFAULT_UA


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class ScopeViolation(RuntimeError):
    """Raised when a request would leave the authorized scan scope."""


class RequestBudgetExceeded(RuntimeError):
    """Raised after the configured request budget has been exhausted."""


@dataclass
class HttpResponse:
    url: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    content: bytes = b""
    elapsed_ms: int = 0
    error: str = ""
    history: list[tuple[int, str]] = field(default_factory=list)
    truncated: bool = False
    out_of_scope: bool = False

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")

    @property
    def is_html(self) -> bool:
        content_type = self.content_type.lower()
        if "html" in content_type:
            return True
        head = self.text[:500].lstrip().lower()
        return head.startswith("<!doctype html") or head.startswith("<html")

    @property
    def title(self) -> str:
        from bs4 import BeautifulSoup

        try:
            soup = BeautifulSoup(self.text[:200_000], "html.parser")
            node = soup.find("title")
            return " ".join(node.get_text(" ", strip=True).split())[:180] if node else ""
        except Exception:
            return ""

    def snippet(self, max_len: int = 360) -> str:
        text = " ".join(self.text.split())
        return text[:max_len]


def normalize_url(url: str) -> str:
    parts = urlsplit(url)
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower()
    if not host:
        return url
    port = parts.port
    default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]"
    if port and not default:
        netloc = f"{netloc}:{port}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


class HttpClient:
    """Thread-safe wrapper around requests with strict host/port scope.

    Requests never follow redirects automatically; redirects are checked
    against the scope before being followed.
    """

    def __init__(
        self,
        host: str,
        allowed_ports: set[int] | None = None,
        *,
        timeout: float = 8.0,
        max_requests: int = 1200,
        rate_limit: float = 0.03,
        user_agent: str = DEFAULT_UA,
        verify_tls: bool = False,
    ):
        self.host = host.lower().strip(".")
        self.allowed_ports = set(allowed_ports or {80, 443})
        self.timeout = max(1.0, float(timeout))
        self.max_requests = max(20, int(max_requests))
        self.rate_limit = max(0.0, float(rate_limit))
        self.user_agent = user_agent
        self.verify_tls = verify_tls
        self._lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._last_request = 0.0
        self.request_count = 0
        self._sessions: list[requests.Session] = []
        self._local = threading.local()
        self.errors: list[str] = []

    # -- scope / lifecycle -------------------------------------------------
    def in_scope(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        if parts.scheme.lower() not in ("http", "https"):
            return False
        host = (parts.hostname or "").lower().strip(".")
        if host != self.host:
            return False
        try:
            port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
        except ValueError:
            return False
        return port in self.allowed_ports

    def close(self) -> None:
        with self._lock:
            sessions = list(self._sessions)
            self._sessions.clear()
        for session in sessions:
            try:
                session.close()
            except Exception:
                pass

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            session.trust_env = True
            session.headers.update(
                {
                    "User-Agent": self.user_agent,
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.7",
                    "Cache-Control": "no-cache",
                    "Pragma": "no-cache",
                }
            )
            self._local.session = session
            with self._lock:
                self._sessions.append(session)
        return session

    def _take_budget(self) -> None:
        with self._lock:
            if self.request_count >= self.max_requests:
                raise RequestBudgetExceeded(
                    f"已达到单目标请求上限（{self.max_requests}）"
                )
            self.request_count += 1

    def _pace(self) -> None:
        if self.rate_limit <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            wait = self.rate_limit - (now - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()

    # -- request core ------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        data: Mapping[str, Any] | None = None,
        allow_redirects: bool = True,
        max_redirects: int = 3,
        max_bytes: int = 1_800_000,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        method = method.upper()
        current = url
        if not self.in_scope(current):
            raise ScopeViolation(f"请求越出授权范围：{current}")
        redirects: list[tuple[int, str]] = []
        elapsed_total = 0.0

        for hop in range(max_redirects + 1):
            self._take_budget()
            self._pace()
            started = time.perf_counter()
            try:
                response = self._session().request(
                    method,
                    current,
                    params=params if hop == 0 else None,
                    data=data if hop == 0 else None,
                    timeout=(min(4.5, self.timeout), self.timeout),
                    verify=self.verify_tls,
                    allow_redirects=False,
                    stream=True,
                    headers=dict(headers or {}),
                )
            except requests.RequestException as exc:
                elapsed = int((time.perf_counter() - started) * 1000)
                message = self._friendly_error(exc)
                with self._lock:
                    if message not in self.errors and len(self.errors) < 40:
                        self.errors.append(message)
                return HttpResponse(
                    url=current,
                    status=0,
                    elapsed_ms=elapsed_total + elapsed,
                    error=message,
                    history=redirects,
                )

            elapsed = int((time.perf_counter() - started) * 1000)
            elapsed_total += elapsed
            try:
                # requests has merged params and applied any URL normalization.
                current = normalize_url(str(response.url))
            except Exception:
                pass
            content, truncated = self._read_limited(response, max_bytes)
            text = self._decode(response, content)
            response_headers = {
                str(k).lower(): str(v) for k, v in response.headers.items()
            }

            status = int(response.status_code)
            location = response_headers.get("location", "")
            if allow_redirects and status in (301, 302, 303, 307, 308) and location:
                target = urljoin(current, location)
                redirects.append((status, target))
                if not self.in_scope(target):
                    return HttpResponse(
                        url=current,
                        status=status,
                        headers=response_headers,
                        text=text,
                        content=content,
                        elapsed_ms=elapsed_total,
                        history=redirects,
                        truncated=truncated,
                        out_of_scope=True,
                    )
                if status in (301, 302, 303) and method not in ("GET", "HEAD"):
                    method = "GET"
                    data = None
                current = normalize_url(target)
                continue

            return HttpResponse(
                url=current,
                status=status,
                headers=response_headers,
                text=text,
                content=content,
                elapsed_ms=elapsed_total,
                history=redirects,
                truncated=truncated,
            )

        return HttpResponse(
            url=current,
            status=0,
            error="重定向次数过多",
            elapsed_ms=elapsed_total,
            history=redirects,
        )

    def get(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("POST", url, **kwargs)

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _read_limited(response: requests.Response, max_bytes: int) -> tuple[bytes, bool]:
        chunks: list[bytes] = []
        total = 0
        truncated = False
        try:
            for chunk in response.iter_content(chunk_size=16_384):
                if not chunk:
                    continue
                chunks.append(chunk)
                total += len(chunk)
                if total >= max_bytes:
                    truncated = True
                    break
        except requests.RequestException:
            pass
        finally:
            try:
                response.close()
            except Exception:
                pass
        return b"".join(chunks)[:max_bytes], truncated

    @staticmethod
    def _decode(response: requests.Response, content: bytes) -> str:
        encoding = response.encoding
        if not encoding:
            try:
                encoding = requests.utils.get_encoding_from_headers(response.headers)
            except Exception:
                encoding = None
        if not encoding:
            try:
                encoding = response.apparent_encoding
            except Exception:
                encoding = "utf-8"
        try:
            return content.decode(encoding or "utf-8", errors="replace")
        except (LookupError, TypeError):
            return content.decode("utf-8", errors="replace")

    @staticmethod
    def _friendly_error(exc: requests.RequestException) -> str:
        name = exc.__class__.__name__
        text = str(exc).strip()
        if isinstance(exc, requests.exceptions.ConnectTimeout):
            return "连接超时"
        if isinstance(exc, requests.exceptions.ReadTimeout):
            return "读取超时"
        if isinstance(exc, requests.exceptions.SSLError):
            return "TLS 握手失败"
        if isinstance(exc, requests.exceptions.TooManyRedirects):
            return "重定向次数过多"
        if isinstance(exc, requests.exceptions.ConnectionError):
            return "连接失败或主机不可达"
        return f"{name}: {text[:160]}"
