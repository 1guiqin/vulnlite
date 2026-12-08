"""Build safe, deduplicated injection-test inputs from crawled evidence."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .models import FormRecord, WebPage


SKIP_PARAMS = {
    "csrf", "csrf_token", "_csrf", "_token", "authenticity_token",
    "submit", "button", "file", "upload", "password", "passwd",
    "captcha", "code", "otp", "mfa", "totp", "remember",
}

TESTABLE_TYPES = {
    "text", "search", "email", "url", "tel", "number", "textarea", "select-one",
    "",
}

UNTESTED_TYPES = {
    "file", "checkbox", "radio", "password", "submit", "button", "reset",
    "image", "color", "range", "date", "datetime-local", "month", "week",
}


@dataclass
class AttackInput:
    url: str
    method: str
    params: dict[str, str] = field(default_factory=dict)
    data: dict[str, str] = field(default_factory=dict)
    target_param: str = ""
    source: str = ""
    page_url: str = ""

    @property
    def action_url(self) -> str:
        parts = urlsplit(self.url)
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))

    @property
    def display(self) -> str:
        return f"{self.method} {self.url} · {self.target_param}"

    def request_kwargs(self) -> dict[str, object]:
        if self.method.upper() == "POST":
            return {"data": dict(self.data)}
        return {"params": dict(self.params)}

    def override(self, value: str) -> dict[str, object]:
        if self.method.upper() == "POST":
            data = dict(self.data)
            data[self.target_param] = value
            return {"data": data}
        params = dict(self.params)
        params[self.target_param] = value
        return {"params": params}


def _merge_query(url: str) -> tuple[str, dict[str, str]]:
    parts = urlsplit(url)
    params = dict(parse_qsl(parts.query, keep_blank_values=True))
    clean = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    return clean, params


def build_attack_inputs(
    pages: list[WebPage],
    forms: list[FormRecord],
    parameter_urls: list[str],
    *,
    allow_post_forms: bool = False,
    limit: int = 36,
) -> list[AttackInput]:
    inputs: list[AttackInput] = []
    seen: set[tuple[str, str, str, str]] = set()

    def add(item: AttackInput) -> None:
        # Same endpoint+parameter is tested once even if it appeared as both a
        # crawled URL and an HTML form (the source label is only informational).
        key = (item.method.upper(), item.action_url, item.target_param, "")
        if key in seen or len(inputs) >= limit:
            return
        seen.add(key)
        inputs.append(item)

    # Query strings observed on crawled pages and links.
    for url in [page.url for page in pages] + list(parameter_urls):
        clean, params = _merge_query(url)
        for name in params:
            lower = name.lower()
            if lower in SKIP_PARAMS or lower.startswith("utm_") or lower in {"gclid", "fbclid"}:
                continue
            add(
                AttackInput(
                    url=clean,
                    method="GET",
                    params=params,
                    target_param=name,
                    source="URL 参数",
                    page_url=url,
                )
            )

    # HTML forms. POST forms are opt-in because they may have side effects.
    for form in forms:
        method = form.method.upper()
        if method == "POST" and not allow_post_forms:
            continue
        clean, action_query = _merge_query(form.action)
        fields: dict[str, str] = {}
        testable: list[str] = []
        for field in form.fields:
            field_type = (field.field_type or "text").lower()
            if field_type in UNTESTED_TYPES:
                continue
            if field.name.lower() in SKIP_PARAMS:
                continue
            value = field.value
            if not value:
                value = "1" if field_type == "number" else "vulnlite"
            fields[field.name] = value
            if field_type in TESTABLE_TYPES:
                testable.append(field.name)
        if not testable:
            continue
        if method == "GET":
            merged = dict(action_query)
            merged.update(fields)
            for name in testable:
                add(
                    AttackInput(
                        url=clean,
                        method="GET",
                        params=merged,
                        target_param=name,
                        source="GET 表单",
                        page_url=form.page_url,
                    )
                )
        else:
            for name in testable:
                add(
                    AttackInput(
                        url=form.action,
                        method="POST",
                        params=action_query,
                        data=fields,
                        target_param=name,
                        source="POST 表单",
                        page_url=form.page_url,
                    )
                )
    return inputs
