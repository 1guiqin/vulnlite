"""Target validation, normalization and dedupe helpers."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, urlparse, urlunparse

from .models import Target, TargetType, short_id


class TargetValidationError(ValueError):
    pass


class DuplicateTargetError(TargetValidationError):
    def __init__(self, target: Target):
        self.target = target
        super().__init__(f"目标已存在：{target.url}")


_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _idna_host(host: str) -> str:
    raw = host.strip().strip(".").lower()
    if not raw:
        raise TargetValidationError("主机名不能为空")
    try:
        encoded = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise TargetValidationError("域名包含无法识别的字符") from exc
    if len(encoded) > 253:
        raise TargetValidationError("域名长度超过 253 个字符")
    labels = encoded.split(".")
    for label in labels:
        if not label:
            raise TargetValidationError("域名中存在空标签")
        if not _DOMAIN_LABEL.match(label) or len(label) > 63:
            raise TargetValidationError(f"域名格式不合法：{label}")
    if encoded.startswith("-") or encoded.endswith("-"):
        raise TargetValidationError("域名标签不能以连字符开头或结尾")
    return encoded


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _validate_host(host: str) -> tuple[str, str]:
    host = host.strip()
    if not host:
        raise TargetValidationError("主机名不能为空")
    if "%" in host:
        raise TargetValidationError("不支持带 zone id 的 IPv6 地址")
    try:
        ip = ipaddress.ip_address(host)
        return str(ip), TargetType.IP.value
    except ValueError:
        pass
    return _idna_host(host), TargetType.DOMAIN.value


def _extract_host_port(raw: str) -> tuple[str, int | None, str, str]:
    """Parse schemeless host[:port][/path][?query] without losing IPv6."""
    body, question, query = raw.partition("?")
    # Locate the path separator outside an IPv6 bracket.
    slash = -1
    if body.startswith("["):
        close = body.find("]")
        if close < 0:
            raise TargetValidationError("IPv6 地址缺少右方括号")
        slash = body.find("/", close + 1)
    else:
        slash = body.find("/")
    if slash >= 0:
        authority, path = body[:slash], body[slash:]
    else:
        authority, path = body, ""

    port: int | None = None
    if authority.startswith("["):
        close = authority.find("]")
        if close < 0:
            raise TargetValidationError("IPv6 地址缺少右方括号")
        host = authority[1:close]
        rest = authority[close + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise TargetValidationError("IPv6 地址后的格式不正确")
            port_text = rest[1:]
            if port_text and not port_text.isdigit():
                raise TargetValidationError("端口必须是数字")
            port = int(port_text) if port_text else None
    elif authority.count(":") == 1:
        host, port_text = authority.split(":", 1)
        if port_text:
            if not port_text.isdigit():
                raise TargetValidationError("端口必须是数字")
            port = int(port_text)
    else:
        host = authority
    return host, port, path or "", query


def parse_target(raw: str, existing: list[Target] | None = None) -> Target:
    """Validate and normalize an IP / domain / URL target.

    Raises:
        TargetValidationError: malformed input, unsupported scheme, duplicate.
    """
    existing = existing or []
    original = (raw or "").strip()
    if not original:
        raise TargetValidationError("请输入 IP、域名或 URL")
    if len(original) > 2048:
        raise TargetValidationError("目标长度超出限制")
    if _CONTROL.search(original):
        raise TargetValidationError("目标包含非法控制字符")
    if any(ch.isspace() for ch in original):
        raise TargetValidationError("目标不能包含空格")

    has_scheme = "://" in original
    if has_scheme:
        parsed = urlparse(original)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise TargetValidationError("仅支持 http / https 协议")
        if not parsed.hostname:
            raise TargetValidationError("URL 缺少有效主机名")
        if parsed.username or parsed.password:
            raise TargetValidationError("URL 不能包含用户名或密码")
        host, host_kind = _validate_host(parsed.hostname)
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise TargetValidationError("端口不合法") from exc
        path = parsed.path or "/"
        query = parsed.query
        target_type = TargetType.URL.value
    else:
        host_text, parsed_port, path, query = _extract_host_port(original)
        host, host_kind = _validate_host(host_text)
        scheme = "http"
        port = parsed_port or 80
        target_type = TargetType.URL.value if (path or query) else host_kind

    if not (1 <= int(port) <= 65535):
        raise TargetValidationError("端口必须位于 1–65535")
    if not path.startswith("/"):
        path = "/" + path
    if _CONTROL.search(path) or _CONTROL.search(query):
        raise TargetValidationError("URL 路径包含非法字符")
    # Reject malformed percent escapes early (requests would otherwise raise).
    for part in (path, query):
        if re.search(r"%(?![0-9A-Fa-f]{2})", part):
            raise TargetValidationError("URL 中存在不完整的百分号编码")
    path = path or "/"
    parsed_for_clean = urlparse(
        urlunparse((scheme, "placeholder", path, "", query, ""))
    )
    path = parsed_for_clean.path or "/"
    query = parsed_for_clean.query

    target = Target(
        id=short_id("T"),
        raw=original,
        target_type=target_type,
        scheme=scheme,
        host=host,
        port=int(port),
        path=path,
        query=query,
    )
    for item in existing:
        if item.canonical == target.canonical:
            raise DuplicateTargetError(item)
    return target


def parse_ports(text: str, *, max_ports: int = 256) -> list[int]:
    """Parse '80,443,8000-8010' into a sorted unique port list."""
    text = (text or "").strip()
    if not text:
        raise ValueError("请输入端口，例如 80,443,8000-8010")
    ports: set[int] = set()
    for chunk in text.replace("，", ",").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_text, _, end_text = chunk.partition("-")
            if not start_text.isdigit() or not end_text.isdigit():
                raise ValueError(f"端口范围不合法：{chunk}")
            start, end = int(start_text), int(end_text)
            if start > end:
                start, end = end, start
            if start < 1 or end > 65535:
                raise ValueError("端口必须位于 1–65535")
            if end - start > 1024:
                raise ValueError("单个端口范围不能超过 1024 个端口")
            ports.update(range(start, end + 1))
        else:
            if not chunk.isdigit():
                raise ValueError(f"端口不合法：{chunk}")
            port = int(chunk)
            if not 1 <= port <= 65535:
                raise ValueError("端口必须位于 1–65535")
            ports.add(port)
        if len(ports) > max_ports:
            raise ValueError(f"自定义端口不能超过 {max_ports} 个")
    if not ports:
        raise ValueError("未解析到有效端口")
    return sorted(ports)


def same_host(url: str, expected_host: str) -> bool:
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return False
    return host.lower().strip(".") == expected_host.lower().strip(".")


def safe_unquote(value: str) -> str:
    try:
        return unquote(value)
    except Exception:
        return value
