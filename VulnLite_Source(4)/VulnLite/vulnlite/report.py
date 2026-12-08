"""TXT / Markdown report generation with screenshot asset bundling."""

from __future__ import annotations

import re
import shutil
import time
from pathlib import Path
from typing import Iterable

from .models import (
    CATEGORY_LABELS,
    RISK_LABELS,
    ScanBundle,
    ScanResult,
    ScreenshotRecord,
)


def _clean(text: str, limit: int = 4000) -> str:
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(ch for ch in text if ch >= " " or ch in "\n\t")
    return text[:limit]


def _md_cell(text: str, limit: int = 120) -> str:
    value = " ".join(_clean(text, limit).split())
    return value.replace("|", "\\|")


def _md_code(text: str, limit: int = 3000) -> str:
    value = _clean(text, limit).replace("```", "'''")
    return f"```text\n{value}\n```"


def _risk_badge(level: str) -> str:
    # Plain Markdown only: emoji font support is inconsistent in Windows viewers,
    # while bold Chinese labels are universally readable.
    return {
        "high": "**高危**",
        "medium": "**中危**",
        "low": "**低危**",
        "info": "信息",
    }.get(level, level)


def _risk_emoji(level: str) -> str:
    return {"high": "高危", "medium": "中危", "low": "低危", "info": "信息"}.get(
        level, level
    )


def _safe_stem(value: str) -> str:
    value = re.sub(r"[^0-9A-Za-z_.-]+", "_", value)
    return value.strip("._") or "report"


def suggested_filename(bundle: ScanBundle, extension: str) -> str:
    stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime())
    return f"VulnLite_ScanReport_{stamp}.{extension.lstrip('.')}"


class ReportExporter:
    def __init__(self, bundle: ScanBundle):
        self.bundle = bundle

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def export(self, path: str | Path, fmt: str | None = None) -> Path:
        path = Path(path)
        fmt = (fmt or path.suffix.lstrip(".") or "md").lower()
        path.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "txt":
            return self.export_txt(path)
        return self.export_markdown(path)

    def preview_markdown(self, max_chars: int = 16_000) -> str:
        """Render the Markdown report without copying screenshot assets."""
        return self._markdown({}, preview=True)[:max_chars]

    def export_markdown(self, path: str | Path) -> Path:
        path = Path(path)
        if path.suffix.lower() != ".md":
            path = path.with_suffix(".md")
        path.parent.mkdir(parents=True, exist_ok=True)
        assets = self._prepare_assets(path)
        image_map = self._copy_images(assets)
        content = self._markdown(image_map)
        path.write_text(content, encoding="utf-8")
        return path

    def export_txt(self, path: str | Path) -> Path:
        path = Path(path)
        if path.suffix.lower() != ".txt":
            path = path.with_suffix(".txt")
        path.parent.mkdir(parents=True, exist_ok=True)
        assets = self._prepare_assets(path)
        self._copy_images(assets)
        path.write_text(self._text(), encoding="utf-8")
        return path

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------
    @property
    def title(self) -> str:
        targets = self.bundle.targets
        if len(targets) == 1:
            return f"VulnLite 安全扫描报告 · {targets[0].host}"
        return f"VulnLite 安全扫描报告 · {len(targets)} 个目标"

    def _prepare_assets(self, report_path: Path) -> Path:
        assets = report_path.parent / f"{report_path.stem}_assets"
        assets.mkdir(parents=True, exist_ok=True)
        return assets

    def _copy_images(self, assets: Path) -> dict[str, str]:
        mapping: dict[str, str] = {}
        seen: set[str] = set()
        for result in self.bundle.results:
            for index, shot in enumerate(result.screenshots, start=1):
                source = Path(shot.annotated_path or shot.image_path)
                if not source.is_file():
                    continue
                filename = f"{_safe_stem(result.target.host)}_{index:02d}_{source.name}"
                destination = assets / filename
                try:
                    if source.resolve() != destination.resolve():
                        shutil.copy2(source, destination)
                except OSError:
                    continue
                mapping[shot.image_path] = f"{assets.name}/{filename}"
                seen.add(filename)
        _ = seen
        return mapping

    @staticmethod
    def _target_counts(result: ScanResult) -> tuple[int, int, int, int]:
        return result.high_count, result.medium_count, result.low_count, result.open_ports

    # ------------------------------------------------------------------
    # Markdown
    # ------------------------------------------------------------------
    def _markdown(self, image_map: dict[str, str], *, preview: bool = False) -> str:
        bundle = self.bundle
        lines: list[str] = [
            "# VulnLite 自动化漏洞扫描报告",
            "",
            f"> **目标数量**：{len(bundle.results)}　|　"
            f"**整体风险**：{_risk_badge(bundle.risk_level)}　|　"
            f"**发现总数**：{bundle.total_findings}",
            "",
            f"- 扫描会话：`{bundle.bundle_id}`",
            f"- 开始时间：{bundle.started_at}",
            f"- 结束时间：{bundle.finished_at}",
            f"- 风险模型：{bundle.model_info.get('name', 'VulnLite-RiskNet')}"
            f"（准确率 {bundle.model_info.get('train_accuracy', '—')}）",
            f"- 授权声明：仅对已获得明确授权的目标执行只读安全测试。",
            "",
            "## 1. 风险摘要",
            "",
            "| 目标 | 风险等级 | 评分 | 高危 | 中危 | 低危 | 开放端口 |",
            "|---|---|---:|---:|---:|---:|---:|",
        ]
        for result in bundle.results:
            high, medium, low, ports = self._target_counts(result)
            lines.append(
                f"| {_md_cell(result.target.url)} | {_risk_badge(result.risk_level)} | "
                f"{result.risk_score * 100:.0f} | {high} | {medium} | {low} | {ports} |"
            )
        lines += ["", "### 优先修复清单", ""]
        top_findings = sorted(
            [f for result in bundle.results for f in result.findings],
            key=lambda f: f.risk_score,
            reverse=True,
        )[:12]
        if top_findings:
            lines += [
                "| # | 风险 | 类型 | 标题 | 位置 | 置信度 |",
                "|---:|---|---|---|---|---:|",
            ]
            for index, finding in enumerate(top_findings, start=1):
                location = finding.url or finding.target_url
                lines.append(
                    f"| {index} | {_risk_badge(finding.risk_level)} | "
                    f"{_md_cell(finding.category_label, 30)} | "
                    f"{_md_cell(finding.title, 100)} | "
                    f"{_md_cell(location, 130)} | {finding.confidence:.0%} |"
                )
        else:
            lines.append("本次扫描未发现需要立即处理的风险项。")

        lines += ["", "## 2. 目标详情", ""]
        for target_index, result in enumerate(bundle.results, start=1):
            target = result.target
            lines += [
                f"### 2.{target_index} {target.url}",
                "",
                f"- 类型：{target.type_label}",
                f"- 主机：`{target.host}`　端口：`{target.port}`",
                f"- 解析地址：`{result.metadata.get('resolved_ip', '—')}`",
                f"- 风险等级：{_risk_badge(result.risk_level)}　"
                f"评分：**{result.risk_score * 100:.0f}/100**",
                f"- 目录引擎：{result.metadata.get('directory_engine', '未执行')}",
                f"- 目录有效：{result.metadata.get('directory_found', 0)} / "
                f"{len(result.directories)} 条测试路径",
                f"- 请求数：{result.request_count}　页面：{len(result.pages)}　"
                f"截图：{len(result.screenshots)}",
                "",
            ]
            lines += self._markdown_findings(result)
            lines += self._markdown_ports(result)
            lines += self._markdown_directories(result)
            lines += self._markdown_screenshots(result, image_map, preview=preview)
            lines += self._markdown_pages(result)
            if result.errors:
                lines += ["#### 运行告警", ""]
                for error in result.errors[:20]:
                    lines.append(f"- {_md_cell(error, 300)}")
                lines.append("")

        lines += [
            "## 3. 方法与免责声明",
            "",
            "- 扫描流程：TCP 端口探测 → 同源爬虫 → dirsearch 目录探测 → SQLi/XSS 只读探测 → "
            "无头浏览器截图与图像识别 → 本地 ML 风险分级。",
            "- 目录探测仅发送 GET 请求，命中状态码包括 200 / 301 / 302 / 401 / 403。",
            "- SQLi 检测基于数据库报错特征和布尔响应差异；XSS 基于未编码回显；"
            "两者均可能产生误报，需人工复核。",
            "- 图像识别通过版式、留白、对比度、红色警示区域等特征，结合 HTTP 状态、"
            "密码输入框与页面文本进行联合判断。",
            f"- 风险模型：{bundle.model_info.get('disclaimer', '仅用于优先级排序。')}",
            "- 本报告不构成渗透测试结论，也不代表目标不存在其他漏洞。",
            "",
            "---",
            "",
            "Generated by **VulnLite 1.0** · 本地运行 · 不上传扫描数据",
        ]
        return "\n".join(lines) + "\n"

    def _markdown_findings(self, result: ScanResult) -> list[str]:
        if not result.findings:
            return ["#### 风险发现", "", "未发现规则命中的风险项。", ""]
        lines = ["#### 风险发现", ""]
        for index, finding in enumerate(result.findings, start=1):
            lines += [
                f"##### {index}. {_risk_badge(finding.risk_level)} · {_clean(finding.title, 200)}",
                "",
                f"- **类型**：{CATEGORY_LABELS.get(finding.category, finding.category)}",
                f"- **置信度**：{finding.confidence:.0%}　"
                f"**风险评分**：{finding.risk_score * 100:.0f}/100",
                f"- **位置**：`{_clean(finding.url or finding.target_url, 500)}`",
            ]
            parameter = finding.metadata.get("parameter")
            if parameter:
                lines.append(f"- **参数**：`{_clean(str(parameter), 100)}`")
            lines += [
                "",
                _clean(finding.description, 1500),
                "",
            ]
            if finding.evidence:
                lines += ["**证据**", "", _md_code(finding.evidence), ""]
            if finding.recommendation:
                lines += ["**修复建议**", "", _clean(finding.recommendation, 1000), ""]
            probabilities = finding.metadata.get("ml_probabilities")
            if isinstance(probabilities, dict):
                lines.append(
                    "- ML 概率："
                    + "　".join(
                        f"{_risk_emoji(k)} {float(v):.1%}" for k, v in probabilities.items()
                    )
                )
                lines.append("")
        return lines

    def _markdown_ports(self, result: ScanResult) -> list[str]:
        lines = ["#### 开放端口", ""]
        if not result.ports:
            return lines + ["未发现开放端口。", ""]
        lines += ["| 端口 | 服务 | 状态 | 延迟 | Banner |", "|---:|---|---|---:|---|"]
        for port in result.ports:
            lines.append(
                f"| {port.port} | {_md_cell(port.service, 40)} | {port.state} | "
                f"{port.latency_ms} ms | {_md_cell(port.banner or '—', 160)} |"
            )
        lines.append("")
        return lines

    def _markdown_directories(self, result: ScanResult) -> list[str]:
        lines = ["#### 目录 / 路径发现（全部测试路径）", ""]
        if not result.directories:
            return lines + ["目录字典未返回任何路径。", ""]
        lines += ["| 路径 | 状态码 | 长度 | 分类 | 标题 / 备注 |", "|---|---:|---:|---|---|"]
        for item in result.directories:
            detail = item.title or item.redirect or item.note or "—"
            if item.note:
                detail = f"{detail}（{item.note}）"
            lines.append(
                f"| `{_md_cell(item.path, 120)}` | {item.status} | {item.length} | "
                f"{_md_cell(item.category, 30)} | {_md_cell(detail, 160)} |"
            )
        lines.append("")
        return lines

    def _markdown_screenshots(
        self, result: ScanResult, image_map: dict[str, str], *, preview: bool = False
    ) -> list[str]:
        if not result.screenshots:
            return []
        lines = ["#### 截图与图像识别", ""]
        for index, shot in enumerate(result.screenshots, start=1):
            lines += [
                f"**{index}. {_md_cell(shot.title or shot.page_url, 120)}**",
                "",
                f"- 页面：`{_clean(shot.page_url, 500)}`",
                f"- 识别：{shot.label_text}（{shot.confidence:.0%}）"
                + ("　· 降级渲染" if shot.fallback else ""),
                f"- 依据：{_md_cell('；'.join(shot.reasons), 300)}",
            ]
            relative = image_map.get(shot.image_path)
            if relative:
                lines += ["", f"![{shot.label_text}]({relative})", ""]
            elif preview:
                lines.append("- 截图将在导出时复制到报告同级 assets 目录。")
                lines.append("")
            else:
                lines.append("- 截图文件缺失或未打包。")
                lines.append("")
        return lines

    def _markdown_pages(self, result: ScanResult) -> list[str]:
        if not result.pages:
            return []
        lines = [
            "#### 爬虫页面",
            "",
            "| 页面 | HTTP | 标题 | 表单 |",
            "|---|---:|---|---:|",
        ]
        for page in result.pages[:80]:
            lines.append(
                f"| {_md_cell(page.url, 180)} | {page.status} | "
                f"{_md_cell(page.title or '—', 100)} | {len(page.forms)} |"
            )
        lines.append("")
        return lines

    # ------------------------------------------------------------------
    # Plain text
    # ------------------------------------------------------------------
    def _text(self) -> str:
        bundle = self.bundle
        line = "=" * 78
        thin = "-" * 78
        rows: list[str] = [
            line,
            "  VulnLite 自动化漏洞扫描报告",
            line,
            f"扫描会话 : {bundle.bundle_id}",
            f"开始时间 : {bundle.started_at}",
            f"结束时间 : {bundle.finished_at}",
            f"目标数量 : {len(bundle.results)}",
            f"风险等级 : {RISK_LABELS.get(bundle.risk_level, bundle.risk_level)}",
            f"发现总数 : {bundle.total_findings}",
            f"风险模型 : {bundle.model_info.get('name', 'VulnLite-RiskNet')} "
            f"(accuracy={bundle.model_info.get('train_accuracy', '-')})",
            thin,
            "授权声明 : 仅对已获得明确授权的目标执行只读安全测试。",
            line,
            "",
            "风险摘要",
            thin,
        ]
        for result in bundle.results:
            rows.append(
                f"[{RISK_LABELS.get(result.risk_level, result.risk_level)}] "
                f"{result.target.url}  score={result.risk_score * 100:.0f}  "
                f"high={result.high_count} medium={result.medium_count} "
                f"low={result.low_count} ports={result.open_ports}"
            )
        rows += ["", line, "目标详情", line, ""]
        for result in bundle.results:
            target = result.target
            rows += [
                f"目标: {target.url}",
                f"类型: {target.type_label} | 主机: {target.host} | 端口: {target.port}",
                f"解析: {result.metadata.get('resolved_ip', '-')}",
                f"风险: {RISK_LABELS.get(result.risk_level, result.risk_level)} "
                f"({result.risk_score * 100:.0f}/100) | 请求: {result.request_count}",
                f"目录引擎: {result.metadata.get('directory_engine', '未执行')}",
                f"页面: {len(result.pages)} | 目录有效: "
                f"{result.metadata.get('directory_found', 0)}/"
                f"{len(result.directories)} | 截图: {len(result.screenshots)}",
                thin,
            ]
            if result.findings:
                rows.append("风险发现:")
                for index, finding in enumerate(result.findings, start=1):
                    rows += [
                        f"  {index}. [{RISK_LABELS.get(finding.risk_level, finding.risk_level)}] "
                        f"{finding.title}",
                        f"     类型: {CATEGORY_LABELS.get(finding.category, finding.category)}"
                        f" | 置信度: {finding.confidence:.0%}"
                        f" | 评分: {finding.risk_score * 100:.0f}",
                        f"     位置: {finding.url or finding.target_url}",
                    ]
                    if finding.metadata.get("parameter"):
                        rows.append(f"     参数: {finding.metadata['parameter']}")
                    rows += [
                        "     描述: " + _clean(finding.description, 1200).replace("\n", "\n           "),
                    ]
                    if finding.evidence:
                        rows.append("     证据:")
                        for evidence_line in _clean(finding.evidence, 3000).splitlines():
                            rows.append(f"       {evidence_line}")
                    if finding.recommendation:
                        rows.append("     建议: " + _clean(finding.recommendation, 1000))
                    rows.append("")
            else:
                rows += ["风险发现: 无规则命中的风险项。", ""]
            rows.append("开放端口:")
            if result.ports:
                for port in result.ports:
                    rows.append(
                        f"  {port.port}/tcp  {port.service:<18} {port.latency_ms} ms  "
                        f"{port.banner[:100]}"
                    )
            else:
                rows.append("  无")
            rows.append("")
            rows.append(
                f"目录发现（全部 {len(result.directories)} 条路径，"
                f"有效 {result.metadata.get('directory_found', 0)} 条）:"
            )
            if result.directories:
                for item in result.directories:
                    rows.append(
                        f"  [{item.status}] {item.path}  ({item.length} bytes, "
                        f"{item.category}) {item.title or item.redirect or item.note}"
                    )
            else:
                rows.append("  无")
            rows.append("")
            if result.screenshots:
                rows.append("截图与图像识别:")
                for shot in result.screenshots:
                    rows.append(
                        f"  - {shot.page_url} -> {shot.label_text} "
                        f"({shot.confidence:.0%})"
                    )
                    rows.append(f"    依据: {'；'.join(shot.reasons)}")
                    rows.append(f"    文件: {shot.annotated_path or shot.image_path}")
                rows.append("")
            if result.pages:
                rows.append("爬虫页面:")
                for page in result.pages[:80]:
                    rows.append(f"  [{page.status}] {page.url}  {page.title}")
                rows.append("")
            if result.errors:
                rows.append("运行告警:")
                for error in result.errors[:20]:
                    rows.append(f"  - {_clean(error, 400)}")
                rows.append("")
            rows += [line, ""]

        rows += [
            "方法与免责声明",
            thin,
            "- 流程: 端口探测 -> 爬虫 -> 目录探测 -> SQLi/XSS 只读检测 -> 截图/图像识别 -> ML 分级。",
            "- 目录探测仅发送 GET，记录 200/301/302/401/403 等状态。",
            "- SQLi/XSS 为启发式检测，存在误报可能，需人工复核。",
            f"- {bundle.model_info.get('disclaimer', 'ML 结果仅用于优先级排序。')}",
            "- 本报告不构成完整渗透测试结论。",
            "",
            "Generated by VulnLite 1.0 - local-first security assessment.",
        ]
        return "\n".join(rows) + "\n"


def write_reports(
    bundle: ScanBundle,
    directory: str | Path,
    formats: Iterable[str] = ("md",),
) -> list[Path]:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    exporter = ReportExporter(bundle)
    outputs: list[Path] = []
    for fmt in formats:
        filename = suggested_filename(bundle, fmt)
        outputs.append(exporter.export(directory / filename, fmt))
    return outputs
