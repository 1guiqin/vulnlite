"""Automated scanning pipeline: recon, discovery, checks, vision and risk ML."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from .config import AppPaths
from .crawler import Crawler, CrawlResult
from .directory import DirectoryScanner, load_dictionary
from .dirsearch_scanner import (
    DIRSEARCH_VERSION,
    INTERESTING_STATUS,
    DirsearchScanner,
    DirsearchUnavailable,
    dirsearch_available,
)
from .http_client import HttpClient, RequestBudgetExceeded
from .image_analysis import analyze_screenshot
from .models import (
    Category,
    DirectoryResult,
    Finding,
    PortResult,
    RiskLevel,
    ScanBundle,
    ScanOptions,
    ScanResult,
    ScreenshotRecord,
    Target,
    WebPage,
    now_iso,
    short_id,
)
from .port_scanner import (
    RISKY_PORTS,
    PortScanError,
    ports_for_preset,
    scan_ports,
)
from .risk_model import RiskModel, apply_ml_and_aggregate
from .screenshot import ScreenshotCapture
from .sqli import SQLiScanner
from .web_inputs import build_attack_inputs
from .xss import XSSScanner


EventCallback = Callable[[str, dict[str, Any]], None]

STAGES: list[tuple[str, str, float]] = [
    ("ports", "端口探测", 0.16),
    ("crawl", "网页爬虫", 0.26),
    ("directory", "目录爆破", 0.14),
    ("sqli", "SQL 注入检测", 0.16),
    ("xss", "XSS 检测", 0.10),
    ("screenshots", "截图与图像识别", 0.12),
    ("ml", "ML 风险分级", 0.06),
]

STAGE_START: dict[str, float] = {}
_cursor = 0.0
for _key, _label, _weight in STAGES:
    STAGE_START[_key] = _cursor
    _cursor += _weight


class ScanEngine:
    def __init__(
        self,
        options: ScanOptions,
        *,
        paths: AppPaths,
        event_callback: EventCallback | None = None,
        cancel: threading.Event | None = None,
        session_id: str | None = None,
    ):
        self.options = options
        self.paths = paths.ensure()
        self.callback = event_callback
        self.cancel = cancel or threading.Event()
        self.session_id = session_id or short_id("B")
        self.risk_model = RiskModel.instance()
        self._target_index = 0
        self._target_total = 1
        self._current_target: Target | None = None
        self._request_count = 0
        self._finding_count = 0
        self._stage_status: dict[str, str] = {}

    # ------------------------------------------------------------------
    # Event helpers
    # ------------------------------------------------------------------
    def _emit(self, kind: str, **data: Any) -> None:
        if not self.callback:
            return
        try:
            self.callback(kind, data)
        except Exception:
            pass

    def _log(self, message: str, level: str = "info") -> None:
        self._emit(
            "log",
            level=level,
            message=message,
            target=self._current_target.url if self._current_target else "",
        )

    def _progress(self, stage: str, fraction: float, message: str = "") -> float:
        fraction = max(0.0, min(1.0, fraction))
        stage_start = STAGE_START.get(stage, 0.0)
        stage_weight = next((w for k, _, w in STAGES if k == stage), 0.0)
        local = stage_start + stage_weight * fraction
        overall = (
            (self._target_index + local) / max(1, self._target_total) * 100.0
        )
        self._emit(
            "progress",
            progress=round(overall, 1),
            target=self._current_target.url if self._current_target else "",
            stage=stage,
            requests=self._request_count,
            findings=self._finding_count,
            message=message,
        )
        return overall

    def _stage(
        self,
        key: str,
        status: str,
        message: str = "",
        *,
        fraction: float = 0.0,
    ) -> None:
        label = next((label for k, label, _ in STAGES if k == key), key)
        self._stage_status[key] = status
        overall = self._progress(key, 1.0 if status in ("done", "skipped") else fraction, message)
        self._emit(
            "stage",
            stage=key,
            label=label,
            status=status,
            message=message,
            progress=round(overall, 1),
            target=self._current_target.url if self._current_target else "",
        )

    # ------------------------------------------------------------------
    # Main entry
    # ------------------------------------------------------------------
    def scan(self, targets: list[Target]) -> ScanBundle:
        started = now_iso()
        results: list[ScanResult] = []
        self._target_total = max(1, len(targets))
        self._emit(
            "scan_start",
            session_id=self.session_id,
            target_count=len(targets),
            stages=[{"key": k, "label": label} for k, label, _ in STAGES],
            model=self.risk_model.info,
        )
        self._log(
            f"扫描任务已启动：{len(targets)} 个目标，"
            f"请求预算 {self.options.max_requests}/目标。",
            "success",
        )
        for index, target in enumerate(targets):
            if self.cancel.is_set():
                self._log("用户取消了扫描任务。", "warn")
                break
            self._target_index = index
            self._current_target = target
            self._request_count = 0
            self._finding_count = 0
            self._stage_status = {}
            self._emit("target_start", target=target.to_dict(), index=index + 1, total=len(targets))
            for key, label, _ in STAGES:
                self._emit(
                    "stage",
                    stage=key,
                    label=label,
                    status="pending",
                    message="等待执行",
                    progress=round(index / self._target_total * 100, 1),
                    target=target.url,
                )
            result = ScanResult(target=target, scan_id=short_id("S"), started_at=now_iso())
            try:
                self._scan_one(target, result)
            except Exception as exc:  # keep other targets alive
                message = f"目标 {target.url} 扫描异常：{exc}"
                result.errors.append(message)
                self._log(message, "error")
            finally:
                result.finished_at = now_iso()
                result.request_count = self._request_count
                result.metadata.setdefault("browser", ScreenshotCapture().browser_name)
                result.metadata["ml_model"] = self.risk_model.info["name"]
                apply_ml_and_aggregate(result, self.risk_model)
                result.findings.sort(
                    key=lambda f: f.risk_score,
                    reverse=True,
                )
                results.append(result)
                self._finding_count = len(result.findings)
                for finding in result.findings:
                    self._emit("finding", finding=finding.to_dict(), target=target.url)
                self._emit(
                    "target_done",
                    target=target.to_dict(),
                    summary={
                        "findings": len(result.findings),
                        "high": result.high_count,
                        "medium": result.medium_count,
                        "low": result.low_count,
                        "open_ports": result.open_ports,
                        "pages": len(result.pages),
                        "risk_level": result.risk_level,
                        "risk_score": result.risk_score,
                        "requests": result.request_count,
                    },
                )
                self._log(
                    f"{target.url} 完成：{len(result.findings)} 条结果，"
                    f"风险 {result.risk_level}。",
                    "success",
                )
        if self.cancel.is_set() and results:
            self._log("任务已取消，返回已完成的部分结果。", "warn")
        finished = now_iso()
        bundle = ScanBundle(
            bundle_id=self.session_id,
            started_at=started,
            finished_at=finished,
            results=results,
            options=self.options.to_dict(),
            model_info=self.risk_model.info,
        )
        self._emit(
            "done",
            bundle=bundle,
            cancelled=self.cancel.is_set(),
            duration_seconds=round(time.time() - _iso_to_epoch(started), 1),
        )
        return bundle

    # ------------------------------------------------------------------
    # Per-target pipeline
    # ------------------------------------------------------------------
    def _scan_one(self, target: Target, result: ScanResult) -> None:
        self._log(f"开始分析目标 {target.url}", "info")

        # 1) Ports ---------------------------------------------------------
        ports: list[PortResult] = []
        self._stage("ports", "running", "正在探测 TCP 端口…")
        if self.options.scan_ports:
            try:
                port_list = ports_for_preset(
                    self.options.port_preset, self.options.custom_ports
                )
                self._log(f"端口探测：{len(port_list)} 个候选端口。")
                report = scan_ports(
                    target.host,
                    port_list,
                    timeout=min(1.2, max(0.3, self.options.timeout / 4)),
                    threads=self.options.threads,
                    cancel=self.cancel,
                    progress=lambda done, total: self._progress(
                        "ports",
                        done / max(1, total),
                        f"端口探测 {done}/{total}",
                    ),
                )
                ports = report.ports
                result.ports = ports
                result.metadata["resolved_ip"] = report.resolved_ip
                result.metadata["ports_scanned"] = report.scanned
                result.metadata["port_duration_ms"] = report.duration_ms
                if ports:
                    self._log(
                        "开放端口：" + ", ".join(f"{p.port}/{p.service}" for p in ports),
                        "success",
                    )
                else:
                    self._log("未发现开放端口。", "warn")
                for port in ports:
                    finding = self._port_finding(target, port)
                    if finding:
                        result.findings.append(finding)
            except (PortScanError, ValueError) as exc:
                result.errors.append(f"端口扫描：{exc}")
                self._log(f"端口扫描失败：{exc}", "error")
            except RequestBudgetExceeded as exc:
                result.errors.append(str(exc))
            self._stage("ports", "done", f"探测到 {len(ports)} 个开放端口")
        else:
            self._stage("ports", "skipped", "已关闭端口探测")

        if self.cancel.is_set():
            self._mark_remaining_skipped("任务取消")
            return

        # 2) Build web roots ----------------------------------------------
        web_bases = self._web_bases(target, ports)
        result.metadata["web_bases"] = web_bases
        if not web_bases:
            self._log("目标未暴露可访问的 Web 入口，跳过 Web 检测。", "warn")
            self._mark_web_skipped("无 Web 入口")
            self._stage("ml", "running", "正在运行本地风险模型…")
            self._stage("ml", "done", "风险分级完成")
            return
        self._log("Web 入口：" + " · ".join(web_bases), "info")
        allowed_ports = set()
        for base in web_bases:
            parts = urlsplit(base)
            allowed_ports.add(parts.port or (443 if parts.scheme == "https" else 80))
        client = HttpClient(
            target.host,
            allowed_ports,
            timeout=self.options.timeout,
            max_requests=self.options.max_requests,
            rate_limit=self.options.rate_limit,
        )
        crawl_result = CrawlResult()
        pages: list[WebPage] = []
        try:
            # 3) Crawl ----------------------------------------------------
            self._stage("crawl", "running", "正在抓取同源页面…")
            if self.options.crawl:
                seeds = [target.url] + web_bases[:2]
                crawler = Crawler(
                    client,
                    max_pages=self.options.max_pages,
                    max_depth=self.options.crawl_depth,
                    cancel=self.cancel,
                )
                crawl_result = crawler.crawl(
                    seeds,
                    progress=lambda url, visited, total: self._crawl_progress(
                        url, visited, total
                    ),
                )
                pages = crawl_result.pages
                result.pages = pages
                result.parameter_urls = crawl_result.parameter_urls
                for error in crawl_result.errors[:10]:
                    result.errors.append(f"爬虫：{error}")
                self._log(
                    f"爬虫完成：{len(pages)} 个页面，"
                    f"{len(crawl_result.forms)} 个表单，"
                    f"{len(crawl_result.parameter_urls)} 个带参 URL。",
                    "success",
                )
                self._stage("crawl", "done", f"发现 {len(pages)} 个页面")
                if not pages:
                    self._log("未抓取到 HTML 页面，注入类检测可能受影响。", "warn")
            else:
                self._stage("crawl", "skipped", "已关闭网页爬虫")

            if self.cancel.is_set():
                self._mark_remaining_skipped("任务取消")
                return

            # 4) Directory discovery (dirsearch) --------------------------
            if self.options.dir_brute:
                self._stage(
                    "directory",
                    "running",
                    f"正在调用 dirsearch {DIRSEARCH_VERSION} 探测常见路径…",
                )
                try:
                    if dirsearch_available():
                        dir_scanner = DirsearchScanner(
                            client,
                            cancel=self.cancel,
                            timeout=self.options.timeout,
                            max_paths=140,
                        )
                        self._log(
                            f"目录引擎：dirsearch {DIRSEARCH_VERSION} "
                            f"（{len(load_dictionary())} 条路径字典）。",
                            "system",
                        )
                        report = dir_scanner.scan(
                            web_bases[0],
                            progress=lambda done, total: self._progress(
                                "directory",
                                done / max(1, total),
                                f"dirsearch {done}/{total}",
                            ),
                        )
                        directories = report.directories
                        # If an alternate origin exists, probe it as well.
                        if len(web_bases) > 1 and not self.cancel.is_set():
                            self._log(
                                f"目录探测备用入口：{web_bases[1]}"
                            )
                            extra_report = dir_scanner.scan(web_bases[1])
                            extra_directories = extra_report.directories
                            seen = {(d.path, d.status) for d in directories}
                            directories.extend(
                                d
                                for d in extra_directories
                                if (d.path, d.status) not in seen
                            )
                            report.errors.extend(extra_report.errors)
                        result.metadata["directory_engine"] = report.engine
                        result.metadata["directory_tested"] = report.tested
                        for error in report.errors[:8]:
                            result.errors.append(f"dirsearch：{error}")
                            self._log(f"dirsearch：{error}", "warn")
                    else:
                        # Keep the scanner useful in minimal environments, but
                        # make it explicit that this is a fallback, not dirsearch.
                        self._log(
                            "未检测到 dirsearch，临时回退到内置只读目录扫描；"
                            "请安装 requirements.txt 以启用 dirsearch。",
                            "warn",
                        )
                        result.metadata["directory_engine"] = "builtin-fallback"
                        fallback = DirectoryScanner(
                            client,
                            workers=min(10, max(4, self.options.threads // 6)),
                            cancel=self.cancel,
                        )
                        directories = fallback.scan(
                            web_bases[0],
                            progress=lambda done, total: self._progress(
                                "directory",
                                done / max(1, total),
                                f"目录探测 {done}/{total}",
                            ),
                        )
                    result.directories = directories
                    valid_count = sum(
                        1
                        for item in directories
                        if item.status in INTERESTING_STATUS
                        and not item.note.startswith("疑似 soft-404")
                    )
                    result.metadata["directory_found"] = valid_count
                    result.metadata["directory_tested"] = len(directories)
                    self._log(
                        f"目录探测（{result.metadata.get('directory_engine', 'dirsearch')}）："
                        f"测试 {len(directories)} 条路径，有效响应 {valid_count} 条；"
                        "全部路径已写入结果表。",
                        "success",
                    )
                    for finding in self._directory_findings(target, directories):
                        result.findings.append(finding)
                except DirsearchUnavailable as exc:
                    result.errors.append(f"目录探测：{exc}")
                    self._log(str(exc), "error")
                except RequestBudgetExceeded as exc:
                    result.errors.append(str(exc))
                    self._log(str(exc), "warn")
                except Exception as exc:
                    result.errors.append(f"目录探测：{exc}")
                    self._log(f"目录探测失败：{exc}", "error")
                self._stage(
                    "directory",
                    "done",
                    f"测试 {len(result.directories)} 条，有效 "
                    f"{result.metadata.get('directory_found', 0)} 条",
                )
            else:
                self._stage("directory", "skipped", "已关闭目录爆破")

            # 5) Build injection inputs ----------------------------------
            inputs = build_attack_inputs(
                pages,
                crawl_result.forms,
                crawl_result.parameter_urls,
                allow_post_forms=self.options.allow_post_forms,
                limit=30,
            )
            if not inputs and target.query:
                inputs = build_attack_inputs(
                    [],
                    [],
                    [target.url],
                    allow_post_forms=self.options.allow_post_forms,
                    limit=10,
                )

            # 6) SQLi -----------------------------------------------------
            if self.options.sqli and inputs:
                self._stage("sqli", "running", "正在测试 SQL 注入特征…")
                sqli_scanner = SQLiScanner(client, cancel=self.cancel)
                sqli_result = sqli_scanner.scan(
                    inputs,
                    progress=lambda done, total: self._progress(
                        "sqli", done / max(1, total), f"SQLi {done}/{total}"
                    ),
                )
                result.findings.extend(sqli_result.findings)
                for error in sqli_result.errors[:6]:
                    result.errors.append(f"SQLi：{error}")
                self._log(
                    f"SQL 注入检测：测试 {sqli_result.tested_inputs} 个输入，"
                    f"发现 {len(sqli_result.findings)} 个特征。",
                    "success" if sqli_result.findings else "info",
                )
                self._stage("sqli", "done", f"发现 {len(sqli_result.findings)} 个 SQLi 特征")
            else:
                reason = "已关闭" if not self.options.sqli else "无可测试输入"
                self._stage("sqli", "skipped", reason)

            if self.cancel.is_set():
                self._mark_remaining_skipped("任务取消")
                return

            # 7) XSS ------------------------------------------------------
            if self.options.xss and inputs:
                self._stage("xss", "running", "正在测试反射型 XSS…")
                xss_scanner = XSSScanner(client, cancel=self.cancel)
                xss_result = xss_scanner.scan(
                    inputs,
                    progress=lambda done, total: self._progress(
                        "xss", done / max(1, total), f"XSS {done}/{total}"
                    ),
                )
                result.findings.extend(xss_result.findings)
                for error in xss_result.errors[:6]:
                    result.errors.append(f"XSS：{error}")
                self._log(
                    f"XSS 检测：测试 {xss_result.tested_inputs} 个输入，"
                    f"发现 {len(xss_result.findings)} 个反射点。",
                    "success" if xss_result.findings else "info",
                )
                self._stage("xss", "done", f"发现 {len(xss_result.findings)} 个反射点")
            else:
                reason = "已关闭" if not self.options.xss else "无可测试输入"
                self._stage("xss", "skipped", reason)
        finally:
            self._request_count = client.request_count
            for error in client.errors[:6]:
                result.errors.append(f"HTTP：{error}")
            client.close()

        if self.cancel.is_set():
            self._mark_remaining_skipped("任务取消")
            return

        # 8) Screenshots + image analysis --------------------------------
        if self.options.screenshots and pages:
            self._stage("screenshots", "running", "正在生成页面取证截图…")
            try:
                self._capture_and_analyze(target, result)
            except Exception as exc:
                result.errors.append(f"截图分析：{exc}")
                self._log(f"截图分析失败：{exc}", "error")
            self._stage("screenshots", "done", f"完成 {len(result.screenshots)} 张截图")
        else:
            self._stage(
                "screenshots",
                "skipped",
                "已关闭" if not self.options.screenshots else "无可截图页面",
            )

        # 9) ML risk ------------------------------------------------------
        self._stage("ml", "running", "正在运行本地风险模型…")
        self._stage(
            "ml",
            "done",
            f"模型 {self.risk_model.info['name']} · 准确率 "
            f"{self.risk_model.info['train_accuracy']:.1%}",
        )

    # ------------------------------------------------------------------
    # Stage / progress helpers
    # ------------------------------------------------------------------
    def _crawl_progress(self, url: str, visited: int, total: int) -> None:
        fraction = min(0.92, (visited + 1) / max(1, total))
        self._progress("crawl", fraction, f"抓取 {url[:96]}")
        if visited and visited % 4 == 0:
            self._log(f"已抓取 {visited} 个页面，当前 {url[:120]}")

    def _mark_remaining_skipped(self, reason: str) -> None:
        for key, _label, _weight in STAGES:
            if key == "ports" and self._stage_status.get("ports") != "done":
                self._stage(key, "skipped", reason)
                continue
            if self._stage_status.get(key) in ("done", "skipped", "error"):
                continue
            self._stage(key, "skipped", reason)

    def _mark_web_skipped(self, reason: str) -> None:
        for key in ("crawl", "directory", "sqli", "xss", "screenshots"):
            self._stage(key, "skipped", reason)

    # ------------------------------------------------------------------
    # Web roots and findings
    # ------------------------------------------------------------------
    @staticmethod
    def _web_bases(target: Target, ports: list[PortResult]) -> list[str]:
        bases: list[str] = []
        # The explicit target first, so user intent has priority.
        if target.scheme in ("http", "https"):
            bases.append(target.root_url)
        https_ports = {443, 8443, 9443}
        http_ports = {80, 3000, 5000, 7001, 8000, 8080, 8888, 9000}
        for port in sorted(ports, key=lambda p: p.port):
            if port.state != "open":
                continue
            if port.port in https_ports:
                base = f"https://{target.host}:{port.port}/"
            elif port.port in http_ports or port.service.upper().startswith("HTTP"):
                base = f"http://{target.host}:{port.port}/"
            else:
                continue
            if base.rstrip("/") not in [b.rstrip("/") for b in bases]:
                bases.append(base)
        # Always keep one explicit root even if no port scan evidence.
        if not bases and target.scheme in ("http", "https"):
            bases.append(target.root_url)
        deduped: list[str] = []
        for base in bases:
            if base.rstrip("/") not in [item.rstrip("/") for item in deduped]:
                deduped.append(base)
        return deduped[:2]

    def _port_finding(self, target: Target, port: PortResult) -> Finding | None:
        risky = RISKY_PORTS.get(port.port)
        if not risky:
            return None
        title, severity, reason = risky
        evidence = (
            f"端口: {port.port}/tcp\n服务: {port.service}\n"
            f"握手延迟: {port.latency_ms} ms\n"
            f"Banner: {port.banner or '（无）'}"
        )
        return Finding(
            id=short_id("F"),
            target_url=target.url,
            category=Category.PORT,
            title=title,
            severity=severity,
            confidence=0.9,
            description=reason,
            evidence=evidence,
            recommendation=(
                "关闭不必要的公网端口；通过防火墙 / 安全组限制来源；"
                "启用强认证、TLS 与最小权限，并及时更新服务版本。"
            ),
            url=target.url,
            metadata={"port": port.port, "service": port.service, "sensitive": True},
        )

    def _directory_findings(
        self, target: Target, directories: list[DirectoryResult]
    ) -> list[Finding]:
        findings: list[Finding] = []
        sensitive_tokens = (
            ".env", ".git", ".svn", "backup", "www.zip", "database.sql",
            "db.sql", "dump.sql", "config", "appsettings", "phpinfo",
            "docker-compose", ".htaccess", "server-status", "actuator",
            "manager/html", "jmx-console", "nacos",
        )

        def priority(item: DirectoryResult) -> int:
            path = item.path.lower()
            if item.status == 200 and any(t in path for t in sensitive_tokens):
                return 100
            if item.category == "备份文件" and item.status == 200:
                return 95
            if item.category == "管理后台" and item.status in (200, 401, 403):
                return 80
            if item.category == "调试信息" and item.status == 200:
                return 75
            if item.category == "敏感文件" and item.status == 200:
                return 90
            if item.status == 200:
                return 30
            if item.status == 403:
                return 25
            if item.status == 301:
                return 10
            return 5

        for item in sorted(directories, key=priority, reverse=True):
            if len(findings) >= 18:
                break
            if item.status == 404 or item.note.startswith("疑似 soft-404"):
                continue
            if priority(item) < 10:
                continue
            path = item.path.lower()
            sensitive = any(token in path for token in sensitive_tokens)
            status = item.status
            if status == 200 and sensitive:
                severity = RiskLevel.HIGH.value
                title = f"敏感路径可直接访问：{item.path}"
                description = (
                    "该路径返回 200，可能暴露配置、备份、源码或管理能力。"
                    "扫描器仅发送了只读 GET 请求，请人工确认内容与访问控制。"
                )
                recommendation = "立即为敏感资源增加认证与来源限制；将备份和配置文件移出 Web 根目录。"
            elif status == 200 and item.category == "管理后台":
                severity = RiskLevel.MEDIUM.value
                title = f"管理后台可访问：{item.path}"
                description = "发现可能的管理入口。若缺少强认证、MFA 或访问控制，可能成为暴力破解目标。"
                recommendation = "限制管理入口的来源 IP，启用 MFA、速率限制与统一身份认证。"
            elif status in (401, 403) and item.category in ("管理后台", "敏感文件"):
                severity = RiskLevel.LOW.value
                title = f"受限路径存在：{item.path}（HTTP {status}）"
                description = "路径返回 401/403，说明资源存在但访问受限。可结合业务确认是否需要公网暴露。"
                recommendation = "继续保持访问控制，并将管理面收敛到 VPN / 零信任网关。"
            elif status == 200 and item.category == "登录入口":
                severity = RiskLevel.LOW.value
                title = f"登录入口暴露：{item.path}"
                description = "发现登录入口，需确认是否启用 MFA、失败锁定与弱口令防护。"
                recommendation = "为登录入口启用 MFA、速率限制与异常登录监测。"
            elif status == 200:
                severity = RiskLevel.LOW.value
                title = f"发现可访问路径：{item.path}"
                description = f"该路径返回 HTTP 200（{item.length} 字节），已被目录字典命中。"
                recommendation = "确认该路径是否符合预期，避免暴露调试、临时或历史文件。"
            elif status in (301, 302) and item.category in (
                "管理后台", "登录入口", "备份文件", "敏感文件"
            ):
                severity = RiskLevel.LOW.value
                title = f"路径重定向：{item.path}（HTTP {status}）"
                description = "路径返回重定向，目标可能包含登录或管理入口，建议人工复核。"
                recommendation = "检查重定向目标与访问控制策略。"
            else:
                continue
            evidence = (
                f"URL: {item.url}\nHTTP: {status}\n"
                f"长度: {item.length} 字节\n标题: {item.title or '（无）'}\n"
                f"跳转: {item.redirect or '（无）'}\n备注: {item.note or '（无）'}"
            )
            findings.append(
                Finding(
                    id=short_id("F"),
                    target_url=target.url,
                    category=Category.DIRECTORY,
                    title=title,
                    severity=severity,
                    confidence=item.confidence,
                    description=description,
                    evidence=evidence,
                    recommendation=recommendation,
                    url=item.url,
                    metadata={
                        "path": item.path,
                        "status": status,
                        "sensitive": sensitive,
                        "directory_category": item.category,
                    },
                )
            )
        return findings

    # ------------------------------------------------------------------
    # Screenshot + vision
    # ------------------------------------------------------------------
    def _capture_and_analyze(self, target: Target, result: ScanResult) -> None:
        if not result.pages:
            return
        capture = ScreenshotCapture(timeout=min(18.0, max(8.0, self.options.timeout * 2)))
        if not capture.available:
            self._log("未找到 Edge/Chrome，将使用页面结构降级渲染。", "warn")
        candidates = sorted(
            result.pages,
            key=lambda p: (
                0 if p.has_password else
                1 if p.status >= 500 else
                2 if p.error_hint else
                3 if p.status >= 400 else
                4,
                p.depth,
            ),
        )
        seen: set[str] = set()
        selected: list[WebPage] = []
        for page in candidates:
            if page.url in seen:
                continue
            seen.add(page.url)
            selected.append(page)
            if len(selected) >= max(1, self.options.max_screenshots):
                break
        shot_dir = self.paths.screenshots_dir / self.session_id / target.id
        shot_dir.mkdir(parents=True, exist_ok=True)
        for index, page in enumerate(selected, start=1):
            if self.cancel.is_set():
                break
            self._progress(
                "screenshots",
                (index - 1) / max(1, len(selected)),
                f"截图 {index}/{len(selected)}",
            )
            filename = f"{index:02d}_{short_id('')}.png"
            destination = shot_dir / filename
            self._log(f"页面取证：{page.url}")
            captured = capture.capture(
                page.url,
                destination,
                title=page.title,
                status=page.status,
                fallback_reason="浏览器不可用或页面未能在限定时间内完成渲染",
            )
            analysis = analyze_screenshot(
                captured.path,
                page_url=page.url,
                status=page.status,
                title=page.title,
                has_password=page.has_password,
                input_count=sum(len(form.fields) for form in page.forms),
                error_hint=page.error_hint,
            )
            record = ScreenshotRecord(
                page_url=page.url,
                image_path=str(captured.path),
                label=analysis.label,
                label_text=analysis.label_text,
                confidence=analysis.confidence,
                reasons=analysis.reasons,
                features=analysis.features,
                annotated_path=analysis.annotated_path,
                fallback=captured.fallback,
                browser=captured.browser,
                status=page.status,
                title=page.title,
            )
            result.screenshots.append(record)
            if captured.fallback:
                self._log(f"截图降级：{captured.error or '无头浏览器不可用'}", "warn")
            self._log(
                f"图像识别：{analysis.label_text}（{analysis.confidence:.0%}）"
            )
            finding = self._image_finding(target, page, record)
            if finding:
                result.findings.append(finding)
        self._progress("screenshots", 1.0, "截图与识别完成")

    @staticmethod
    def _image_finding(
        target: Target, page: WebPage, record: ScreenshotRecord
    ) -> Finding | None:
        if record.label == "login":
            return Finding(
                id=short_id("F"),
                target_url=target.url,
                category=Category.IMAGE,
                title="识别到登录页面 / 登录框",
                severity=RiskLevel.LOW.value,
                confidence=max(0.55, record.confidence),
                description=(
                    "图像分析与页面结构联合识别到登录入口。登录页面本身不是漏洞，"
                    "但应确认 MFA、失败锁定、弱口令防护与访问控制是否到位。"
                ),
                evidence=(
                    f"页面: {page.url}\nHTTP: {page.status}\n"
                    f"图像判定: {record.label_text} {record.confidence:.0%}\n"
                    f"依据: {'；'.join(record.reasons)}\n截图: {record.image_path}"
                ),
                recommendation="为登录入口启用多因素认证、失败锁定、速率限制和异常登录告警。",
                url=page.url,
                metadata={
                    "image": record.image_path,
                    "screenshot": True,
                    "source": "截图取证",
                    "method": "vision",
                },
            )
        if record.label == "error" and page.status >= 400:
            severity = RiskLevel.MEDIUM.value if page.status >= 500 else RiskLevel.LOW.value
            return Finding(
                id=short_id("F"),
                target_url=target.url,
                category=Category.IMAGE,
                title=f"识别到异常错误页面（HTTP {page.status}）",
                severity=severity,
                confidence=max(0.55, record.confidence),
                description=(
                    "图像分析识别到错误页视觉特征，且服务端返回 4xx/5xx。"
                    "错误页可能泄露堆栈、框架版本或内部路径，建议人工检查。"
                ),
                evidence=(
                    f"页面: {page.url}\nHTTP: {page.status}\n"
                    f"图像判定: {record.label_text} {record.confidence:.0%}\n"
                    f"依据: {'；'.join(record.reasons)}\n截图: {record.image_path}"
                ),
                recommendation="统一错误页，隐藏堆栈与调试信息，并监控 5xx 错误率。",
                url=page.url,
                metadata={
                    "image": record.image_path,
                    "screenshot": True,
                    "source": "截图取证",
                    "method": "vision",
                    "status": page.status,
                },
            )
        return None


def _iso_to_epoch(value: str) -> float:
    try:
        from datetime import datetime

        return datetime.fromisoformat(value).timestamp()
    except Exception:
        return time.time()
