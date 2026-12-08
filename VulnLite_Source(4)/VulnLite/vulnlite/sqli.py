"""Conservative SQL injection checks (error-based and boolean-difference)."""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Callable

from .http_client import HttpClient, HttpResponse, RequestBudgetExceeded
from .models import Category, Finding, RiskLevel, short_id
from .web_inputs import AttackInput


ERROR_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("MySQL 语法错误", re.compile(r"you have an error in your sql syntax", re.I)),
    ("MySQL 警告", re.compile(r"warning\s*[:\-]?\s*mysql", re.I)),
    ("MySQLi 错误", re.compile(r"mysqli?_?(sql)?_?(error|exception)", re.I)),
    ("MSSQL 未闭合引号", re.compile(r"unclosed quotation mark after the character string", re.I)),
    ("MSSQL OLE DB", re.compile(r"microsoft ole db provider for sql server", re.I)),
    ("PostgreSQL 错误", re.compile(r"(pg_query\(\)|postgresql.{0,80}(error|syntax))", re.I)),
    ("PostgreSQL 语法位置", re.compile(r"syntax error at or near", re.I)),
    ("Oracle 错误", re.compile(r"ora-\d{4,5}", re.I)),
    ("SQLite 错误", re.compile(r"sqlite.{0,60}(error|exception|malformed)", re.I)),
    ("通用 SQLSTATE", re.compile(r"\bsqlstate\s*[\[\]:]", re.I)),
    ("JDBC 异常", re.compile(r"java\.sql\.sqlsyntaxerrorexception", re.I)),
    ("SQL 语法错误", re.compile(r"(sql\s*(语法|语句).{0,8}(错误|异常)|syntax error.{0,30}sql)", re.I)),
]

ERROR_PAYLOADS = ["'", '"']
BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    (" AND 1=1", " AND 1=2"),
]

MAX_EVIDENCE = 420


@dataclass
class SQLiScanResult:
    findings: list[Finding] = field(default_factory=list)
    tested_inputs: int = 0
    requests: int = 0
    errors: list[str] = field(default_factory=list)


def _normalize_text(text: str) -> str:
    text = re.sub(r"\s+", " ", text)
    return text[:140_000]


def _similarity(left: str, right: str) -> float:
    if left == right:
        return 1.0
    return SequenceMatcher(None, left[:100_000], right[:100_000], autojunk=False).ratio()


def _new_error_signature(text: str, baseline_text: str) -> tuple[str, str] | None:
    for label, pattern in ERROR_PATTERNS:
        match = pattern.search(text)
        if not match:
            continue
        if pattern.search(baseline_text):
            continue
        start = max(0, match.start() - 100)
        end = min(len(text), match.end() + 220)
        snippet = " ".join(text[start:end].split())[:MAX_EVIDENCE]
        return label, snippet
    return None


def _value_for(input_item: AttackInput) -> str:
    current = (
        input_item.data.get(input_item.target_param, "")
        if input_item.method == "POST"
        else input_item.params.get(input_item.target_param, "")
    )
    return current if current else "1"


class SQLiScanner:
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
    ) -> SQLiScanResult:
        result = SQLiScanResult()
        for index, input_item in enumerate(inputs):
            if self.cancel.is_set():
                break
            if progress:
                progress(index, len(inputs))
            try:
                finding = self._test_input(input_item, result)
            except RequestBudgetExceeded as exc:
                result.errors.append(str(exc))
                break
            except Exception as exc:
                result.errors.append(f"{input_item.display}：{exc}")
                continue
            result.tested_inputs += 1
            if finding:
                result.findings.append(finding)
        if progress:
            progress(len(inputs), len(inputs))
        return result

    def _test_input(self, input_item: AttackInput, result: SQLiScanResult) -> Finding | None:
        base_kwargs = input_item.request_kwargs()
        baseline = self.client.request(
            input_item.method,
            input_item.url,
            allow_redirects=True,
            **base_kwargs,  # type: ignore[arg-type]
        )
        result.requests += 1
        if baseline.error or baseline.status == 0:
            return None
        baseline_norm = _normalize_text(baseline.text)
        original = _value_for(input_item)

        # 1) Error-based probes.
        for payload in ERROR_PAYLOADS:
            probe = original + payload
            response = self.client.request(
                input_item.method,
                input_item.url,
                allow_redirects=True,
                **input_item.override(probe),  # type: ignore[arg-type]
            )
            result.requests += 1
            if response.error or not response.text:
                continue
            signature = _new_error_signature(response.text, baseline_norm)
            if signature:
                label, snippet = signature
                return self._make_finding(
                    input_item,
                    title=f"SQL 注入（错误回显 · {label}）",
                    severity=RiskLevel.HIGH.value,
                    confidence=0.93,
                    payload=probe,
                    evidence=(
                        f"参数: {input_item.target_param}\n"
                        f"Payload: {probe!r}\n"
                        f"命中特征: {label}\n"
                        f"响应片段: {snippet}"
                    ),
                    baseline=baseline,
                    method="error-based",
                )

        # 2) Boolean pair. Only strong, reproducible differences are reported.
        for true_suffix, false_suffix in BOOLEAN_PAIRS:
            true_payload = original + true_suffix
            false_payload = original + false_suffix
            true_response = self.client.request(
                input_item.method,
                input_item.url,
                allow_redirects=True,
                **input_item.override(true_payload),  # type: ignore[arg-type]
            )
            result.requests += 1
            if self.cancel.is_set():
                return None
            false_response = self.client.request(
                input_item.method,
                input_item.url,
                allow_redirects=True,
                **input_item.override(false_payload),  # type: ignore[arg-type]
            )
            result.requests += 1
            if (
                true_response.error
                or false_response.error
                or true_response.status != false_response.status
                or true_response.status >= 400
                or len(true_response.text) < 120
                or len(false_response.text) < 120
            ):
                continue
            true_norm = _normalize_text(true_response.text)
            false_norm = _normalize_text(false_response.text)
            sim_true = _similarity(baseline_norm, true_norm)
            sim_pair = _similarity(true_norm, false_norm)
            length_delta = abs(len(true_norm) - len(false_norm))
            ratio_delta = length_delta / max(1, len(true_norm))
            strong_diff = (sim_pair < 0.955 and sim_true > 0.965) or (
                sim_true > 0.98 and ratio_delta > 0.06 and length_delta > 180
            )
            if not strong_diff:
                continue
            return self._make_finding(
                input_item,
                title="SQL 注入（布尔盲注特征）",
                severity=RiskLevel.HIGH.value,
                confidence=0.66,
                payload=f"{true_payload!r} / {false_payload!r}",
                evidence=(
                    f"参数: {input_item.target_param}\n"
                    f"真条件 Payload: {true_payload!r}\n"
                    f"假条件 Payload: {false_payload!r}\n"
                    f"基线相似度: {sim_true:.3f}；真假响应相似度: {sim_pair:.3f}\n"
                    f"响应长度差: {length_delta} 字节\n"
                    "真条件响应与基线接近、假条件响应明显不同，符合布尔盲注特征。"
                ),
                baseline=baseline,
                method="boolean",
            )
        return None

    def _make_finding(
        self,
        input_item: AttackInput,
        *,
        title: str,
        severity: str,
        confidence: float,
        payload: str,
        evidence: str,
        baseline: HttpResponse,
        method: str,
    ) -> Finding:
        return Finding(
            id=short_id("F"),
            target_url=baseline.url,
            category=Category.SQLI,
            title=title,
            severity=severity,
            confidence=confidence,
            description=(
                "扫描器在参数提交后观察到数据库错误特征，或布尔条件造成了可重复的"
                "响应差异。这通常意味着用户输入被拼接进了 SQL 语句。"
            ),
            evidence=evidence,
            recommendation=(
                "使用参数化查询 / 预编译语句，避免字符串拼接 SQL；"
                "对输入执行类型与白名单校验，收敛数据库错误回显，"
                "并为数据库账号配置最小权限。"
            ),
            url=input_item.url,
            metadata={
                "parameter": input_item.target_param,
                "method": input_item.method,
                "payload": payload,
                "source": input_item.source,
                "technique": method,
                "baseline_status": baseline.status,
            },
        )
