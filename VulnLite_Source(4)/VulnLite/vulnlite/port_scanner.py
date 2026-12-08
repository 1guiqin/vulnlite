"""Concurrent TCP connect port scanner with light service fingerprinting."""

from __future__ import annotations

import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable

from .config import COMMON_PORTS, PORT_PRESETS, WEB_PORTS
from .models import PortResult
from .target_utils import parse_ports


SERVICE_MAP: dict[int, str] = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3",
    111: "rpcbind", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS",
    138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    500: "IKE", 514: "Syslog", 587: "SMTP-submission", 631: "IPP",
    636: "LDAPS", 873: "rsync", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle", 2049: "NFS",
    2375: "Docker", 3000: "HTTP/Dev", 3306: "MySQL", 3389: "RDP",
    5000: "HTTP/Dev", 5432: "PostgreSQL", 5601: "Kibana",
    5900: "VNC", 6379: "Redis", 7001: "WebLogic", 8000: "HTTP-alt",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 8888: "HTTP-alt",
    9000: "HTTP-alt", 9200: "Elasticsearch", 9300: "Elasticsearch",
    9443: "HTTPS-alt", 27017: "MongoDB",
}

HTTP_PROBE_PORTS = set(WEB_PORTS) | {80, 81, 3000, 5000, 7001, 8008, 8081, 8088, 8880}

RISKY_PORTS: dict[int, tuple[str, str, str]] = {
    21: ("FTP 服务暴露", "high", "FTP 明文传输凭据，且常被用于匿名访问或弱口令攻击。"),
    23: ("Telnet 服务暴露", "high", "Telnet 使用明文协议，凭据可被链路监听。"),
    445: ("SMB 服务暴露", "high", "SMB 暴露在公网会显著扩大勒索软件与横向移动风险。"),
    1433: ("MSSQL 数据库暴露", "high", "数据库端口直接可达，可能遭受弱口令与暴力破解。"),
    2375: ("Docker API 暴露", "high", "未加密的 Docker API 可导致容器与宿主机接管。"),
    3306: ("MySQL 数据库暴露", "high", "数据库端口直接可达，应仅允许受信网络访问。"),
    3389: ("RDP 远程桌面暴露", "high", "RDP 暴露在公网常被暴力破解和漏洞利用。"),
    5432: ("PostgreSQL 数据库暴露", "high", "数据库端口直接可达，应限制来源 IP。"),
    5900: ("VNC 服务暴露", "high", "VNC 若使用弱口令可被直接远程控制。"),
    6379: ("Redis 未授权访问风险", "high", "Redis 暴露常伴随未授权访问与写入利用风险。"),
    9200: ("Elasticsearch 暴露", "high", "Elasticsearch 暴露可能导致数据未授权读取。"),
    27017: ("MongoDB 数据库暴露", "high", "MongoDB 历史版本存在未授权访问风险。"),
    1521: ("Oracle 数据库暴露", "medium", "数据库监听器直接可达，建议限制网络访问。"),
    2049: ("NFS 服务暴露", "medium", "NFS 共享暴露可能造成文件系统未授权访问。"),
    7001: ("WebLogic 控制端口暴露", "medium", "应用服务器控制端口暴露，应确认补丁与访问控制。"),
}


@dataclass
class PortScanReport:
    ports: list[PortResult] = field(default_factory=list)
    scanned: int = 0
    duration_ms: int = 0
    resolved_ip: str = ""
    errors: list[str] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state == "open"]


class PortScanError(RuntimeError):
    pass


def ports_for_preset(preset: str, custom: str = "") -> list[int]:
    if preset == "custom":
        return parse_ports(custom)
    if preset in PORT_PRESETS:
        return list(dict.fromkeys(PORT_PRESETS[preset][1]))
    return list(COMMON_PORTS)


def _looks_http(port: int) -> bool:
    return port in HTTP_PROBE_PORTS


def _extract_banner_service(banner: str) -> str:
    upper = banner.upper()
    patterns = [
        ("SSH-", "SSH"), ("FTP", "FTP"), ("SMTP", "SMTP"), ("HTTP/", "HTTP"),
        ("MYSQL", "MySQL"), ("REDIS", "Redis"), ("MONGODB", "MongoDB"),
        ("RDP", "RDP"), ("VNC", "VNC"),
    ]
    for needle, service in patterns:
        if needle in upper:
            return service
    return ""


def _read_banner(sock: socket.socket, limit: int = 1024) -> str:
    chunks: list[bytes] = []
    total = 0
    while total < limit:
        try:
            chunk = sock.recv(512)
        except socket.timeout:
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


def _grab_banner(sock: socket.socket, host: str, port: int, timeout: float) -> str:
    try:
        sock.settimeout(min(0.65, timeout))
        http_request = (
            f"HEAD / HTTP/1.0\r\nHost: {host}\r\n"
            "User-Agent: VulnLite/1.0 (authorized-assessment)\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", "ignore")
        if _looks_http(port):
            sock.sendall(http_request)
            text = _read_banner(sock)
        else:
            # Try passive fingerprinting first (SSH/FTP/SMTP greet on connect).
            sock.settimeout(min(0.3, timeout))
            text = _read_banner(sock, limit=640)
            if not text.strip():
                # Unknown high ports are often HTTP. A single HEAD is harmless
                # and dramatically improves lightweight service fingerprinting.
                try:
                    sock.settimeout(min(0.65, timeout))
                    sock.sendall(http_request)
                    text = _read_banner(sock, limit=768)
                except OSError:
                    pass
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", text)
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return " | ".join(lines[:2])[:220]
    except OSError:
        return ""


def _check_port(
    host: str, port: int, timeout: float, cancel: threading.Event
) -> PortResult | None:
    if cancel.is_set():
        return None
    started = time.perf_counter()
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        latency = int((time.perf_counter() - started) * 1000)
        service = SERVICE_MAP.get(port, "unknown")
        banner = _grab_banner(sock, host, port, timeout)
        if banner:
            detected = _extract_banner_service(banner)
            if detected:
                service = detected
            elif service == "unknown" and "HTTP/" in banner.upper():
                service = "HTTP"
        return PortResult(
            port=port,
            state="open",
            service=service,
            banner=banner,
            latency_ms=latency,
        )
    except (OSError, ValueError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def scan_ports(
    host: str,
    ports: list[int],
    *,
    timeout: float = 0.75,
    threads: int = 64,
    cancel: threading.Event | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> PortScanReport:
    cancel = cancel or threading.Event()
    started = time.perf_counter()
    unique_ports = sorted({p for p in ports if 1 <= p <= 65535})
    if not unique_ports:
        raise PortScanError("端口列表为空")
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise PortScanError(f"无法解析主机 {host}：{exc}") from exc
    resolved = infos[0][4][0] if infos else host

    results: list[PortResult] = []
    completed = 0
    workers = max(1, min(int(threads), 128, len(unique_ports)))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="vl-port") as pool:
        futures = {
            pool.submit(_check_port, host, port, max(0.2, timeout), cancel): port
            for port in unique_ports
        }
        for future in as_completed(futures):
            completed += 1
            if progress:
                progress(completed, len(unique_ports))
            try:
                item = future.result()
            except Exception:
                item = None
            if item is not None:
                results.append(item)
            if cancel.is_set():
                for pending in futures:
                    pending.cancel()
                break

    results.sort(key=lambda item: item.port)
    return PortScanReport(
        ports=results,
        scanned=completed,
        duration_ms=int((time.perf_counter() - started) * 1000),
        resolved_ip=resolved,
    )
