"""Reflected XSS probes using unique, non-destructive marker payloads."""

from __future__ import annotations

import html
import re
import threading
import uuid
from dataclasses import dataclass, field
from typing import Callable

from .http_client import HttpClient, RequestBudgetExceeded
from .models import Category, Finding, RiskLevel, short_id
from .web_inputs import AttackInput


@dataclass
class XSSScanResult:
    findings: list[Finding] = field(default_factory=list)
    tested_inputs: int = 0
    requests: int = 0
    errors: list[str] = field(default_factory=list)


def _payloads(token: str) -> list[str]:
    return [
        f'"><svg/onload=alert("{token}")>',
        f"<img src=x onerror=alert('{token}')>",
    ]


def _context(text: str, needle: str, radius: int = 220) -> str:
    index = text.find(needle)
    if index < 0:
        return ""
    start = max(0, index - radius)
    end = min(len(text), index + len(needle) + radius)
    return " ".join(text[start:end].split())[:520]


def _raw_reflection(text: str, payload: str, token: str) -> tuple[bool, str]:
    if payload in text:
        return True, "完整 payload 原样回显"
    # Tolerate insignificant whitespace normalization while still requiring raw tags.
    compact_text = re.sub(r"\s+", "", text)
    compact_payload = re.sub(r"\s+", "", payload)
    if compact_payload in compact_text:
        return True, "payload 在去除空白后原样回显"
    escaped_text = html.escape(payload)
    if escaped_text in text:
        return False, "payload 被 HTML 实体编码"
    if token in text:
        around = _context(text, token)
        if re.search(r"<(svg|img)[^>]{0,200}" + re.escape(token), around, re.I):
            return True, "危险标签与标记同处 HTML 上下文"
        if re.search(r"on(error|load)\s*=", around, re.I) and "&lt;" not in around:
            return True, "事件属性上下文出现未编码标记"
    return False, ""


class XSSScanner:
    def __init__(
        self,
        client: HttpClient,
        *,
        cancel: threading.Event | None = None,
    ):
        self.client = client
        self.cancel = cancel or threading.Event()

    def scan(
        self,
        inputs: list[AttackInput],
        progress: Callable[[int, int], None] | None = None,
    ) -> XSSScanResult:
        result = XSSScanResult()
        token = "VLT" + uuid.uuid4().hex[:8].upper()
        payloads = _payloads(token)
        for index, input_item in enumerate(inputs):
            if self.cancel.is_set():
                break
            if progress:
                progress(index, len(inputs))
            try:
                findings = self._test_input(input_item, payloads, token, result)
            except RequestBudgetExceeded as exc:
                result.errors.append(str(exc))
                break
            except Exception as exc:
                result.errors.append(f"{input_item.display}：{exc}")
                continue
            result.tested_inputs += 1
            if findings:
                result.findings.append(findings)
                # One proven parameter is enough; avoid four findings per field.
                continue
        if progress:
            progress(len(inputs), len(inputs))
        return result

    def _test_input(
        self,
        input_item: AttackInput,
        payloads: list[str],
        token: str,
        result: XSSScanResult,
    ) -> Finding | None:
        original = (
            input_item.data.get(input_item.target_param, "")
            if input_item.method == "POST"
            else input_item.params.get(input_item.target_param, "")
        )
        for payload in payloads:
            probe = (original + payload) if original else payload
            response = self.client.request(
                input_item.method,
                input_item.url,
                allow_redirects=True,
                **input_item.override(probe),  # type: ignore[arg-type]
            )
            result.requests += 1
            if self.cancel.is_set():
                return None
            if response.error or response.status == 0 or not response.is_html:
                continue
            reflected, reason = _raw_reflection(response.text, payload, token)
            if not reflected:
                continue
            context = _context(response.text, token) or response.snippet()
            return Finding(
                id=short_id("F"),
                target_url=response.url,
                category=Category.XSS,
                title="反射型 XSS（未编码回显）",
                severity=RiskLevel.HIGH.value,
                confidence=0.88 if payload in response.text else 0.75,
                description=(
                    "测试 payload 被原样写入 HTML 响应，浏览器可能将其解析为脚本并执行。"
                    "该问题通常由缺少输出编码或错误的模板拼接导致。"
                ),
                evidence=(
                    f"参数: {input_item.target_param}\n"
                    f"Payload: {probe!r}\n"
                    f"判定: {reason}\n"
                    f"响应片段: {context}"
                ),
                recommendation=(
                    "对所有输出执行上下文相关的 HTML / 属性 / JavaScript 编码；"
                    "优先使用具备自动转义的模板引擎；部署 CSP 作为纵深防御；"
                    "避免把用户输入插入 innerHTML 或事件属性。"
                ),
                url=input_item.url,
                metadata={
                    "parameter": input_item.target_param,
                    "method": input_item.method,
                    "payload": probe,
                    "source": input_item.source,
                    "technical": reason,
                    "status": response.status,
                },
            )
        return None
