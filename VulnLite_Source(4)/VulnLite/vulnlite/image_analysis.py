"""Lightweight screenshot analysis for login forms and error pages.

This is deliberately dependency-light: PIL + NumPy only. It combines visual
geometry/contrast features with page metadata (password fields, HTTP status,
error wording) so results remain explainable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw

from .screenshot import _font


LOGIN_WORDS = re.compile(
    r"(登录|登陆|sign\s*in|log\s*in|账号|用户名|password|username|忘记密码)",
    re.I,
)
ERROR_WORDS = re.compile(
    r"(error|exception|forbidden|not found|internal server|错误|异常|禁止|未找到|失败)",
    re.I,
)


@dataclass
class ImageFeatures:
    width: int
    height: int
    brightness: float
    contrast: float
    edge_density: float
    white_ratio: float
    dark_ratio: float
    red_ratio: float
    colorfulness: float
    content_ratio: float
    center_bias: float
    bg_distance: float
    bbox: tuple[int, int, int, int] = (0, 0, 0, 0)

    def as_dict(self) -> dict[str, float | int | list[int]]:
        return {
            "width": self.width,
            "height": self.height,
            "brightness": round(self.brightness, 2),
            "contrast": round(self.contrast, 2),
            "edge_density": round(self.edge_density, 4),
            "white_ratio": round(self.white_ratio, 4),
            "dark_ratio": round(self.dark_ratio, 4),
            "red_ratio": round(self.red_ratio, 4),
            "colorfulness": round(self.colorfulness, 2),
            "content_ratio": round(self.content_ratio, 4),
            "center_bias": round(self.center_bias, 4),
            "bg_distance": round(self.bg_distance, 2),
            "bbox": list(self.bbox),
        }


@dataclass
class ImageAnalysis:
    label: str = "normal"
    label_text: str = "普通页面"
    confidence: float = 0.0
    reasons: list[str] = field(default_factory=list)
    features: dict[str, float | int | list[int]] = field(default_factory=dict)
    annotated_path: str = ""


def _safe_font(size: int, bold: bool = False):
    try:
        return _font(size, bold)
    except Exception:
        from PIL import ImageFont

        return ImageFont.load_default()


def _content_bbox(mask: np.ndarray) -> tuple[int, int, int, int]:
    height, width = mask.shape
    rows = mask.sum(axis=1)
    cols = mask.sum(axis=0)
    if rows.max(initial=0) < 2 or cols.max(initial=0) < 2:
        return 0, 0, width, height
    row_threshold = max(2, int(width * 0.006))
    col_threshold = max(2, int(height * 0.006))
    ys = np.where(rows > row_threshold)[0]
    xs = np.where(cols > col_threshold)[0]
    if len(xs) == 0 or len(ys) == 0:
        return 0, 0, width, height
    margin = 10
    return (
        max(0, int(xs[0]) - margin),
        max(0, int(ys[0]) - margin),
        min(width, int(xs[-1]) + margin),
        min(height, int(ys[-1]) + margin),
    )


def _bright_card_bbox(gray: np.ndarray) -> tuple[int, int, int, int] | None:
    """Find a light, centered card typical of login forms on light sites."""
    height, width = gray.shape
    y0 = int(height * 0.10)
    bright = gray[y0:, :] > 250
    rows = bright.sum(axis=1)
    cols = bright.sum(axis=0)
    row_threshold = max(8, int(width * 0.18))
    col_threshold = max(8, int((height - y0) * 0.18))
    ys = np.where(rows > row_threshold)[0]
    xs = np.where(cols > col_threshold)[0]
    if len(xs) < 2 or len(ys) < 2:
        return None
    x1, x2 = int(xs[0]) - 8, int(xs[-1]) + 8
    y1, y2 = int(ys[0]) + y0 - 8, int(ys[-1]) + y0 + 8
    x1, x2 = max(0, x1), min(width, x2)
    y1, y2 = max(0, y1), min(height, y2)
    box_width = x2 - x1
    box_height = y2 - y1
    if not (width * 0.18 < box_width < width * 0.92):
        return None
    if not (height * 0.20 < box_height < height * 0.92):
        return None
    center_x = (x1 + x2) / 2 / width
    center_y = (y1 + y2) / 2 / height
    if not (0.28 < center_x < 0.72 and 0.28 < center_y < 0.75):
        return None
    return x1, y1, x2, y2


def _edge_bbox(gray: np.ndarray) -> tuple[int, int, int, int] | None:
    """Estimate the main border/text block, excluding browser chrome."""
    height, width = gray.shape
    y0, y1 = int(height * 0.08), int(height * 0.93)
    crop = gray[y0:y1, :]
    dx = np.abs(np.diff(crop, axis=1))
    dy = np.abs(np.diff(crop, axis=0))
    edges = np.zeros_like(crop, dtype=bool)
    edges[:, :-1] |= dx > 32
    edges[:-1, :] |= dy > 32
    rows = edges.sum(axis=1)
    cols = edges.sum(axis=0)
    row_threshold = max(3, int(width * 0.008))
    col_threshold = max(3, int((y1 - y0) * 0.012))
    ys = np.where(rows > row_threshold)[0]
    xs = np.where(cols > col_threshold)[0]
    if len(xs) < 2 or len(ys) < 2:
        return None
    margin = 12
    x1 = max(0, int(xs[0]) - margin)
    x2 = min(width, int(xs[-1]) + margin)
    y1_abs = max(0, int(ys[0]) + y0 - margin)
    y2 = min(height, int(ys[-1]) + y0 + margin)
    if (x2 - x1) < width * 0.16 or (y2 - y1_abs) < height * 0.12:
        return None
    return x1, y1_abs, x2, y2


def extract_features(image_path: str | Path) -> tuple[ImageFeatures, np.ndarray]:
    with Image.open(image_path) as source:
        image = source.convert("RGB")
    if image.width > 1280:
        ratio = 1280 / image.width
        image = image.resize((1280, max(1, int(image.height * ratio))), Image.Resampling.LANCZOS)
    arr = np.asarray(image, dtype=np.float32)
    gray = arr.mean(axis=2)
    height, width = gray.shape

    dx = np.abs(np.diff(gray, axis=1))
    dy = np.abs(np.diff(gray, axis=0))
    edge_density = float(((dx > 42).mean() + (dy > 42).mean()) / 2)
    white_ratio = float((gray > 238).mean())
    dark_ratio = float((gray < 55).mean())
    red_mask = (
        (arr[:, :, 0] > 135)
        & (arr[:, :, 0] > arr[:, :, 1] + 32)
        & (arr[:, :, 0] > arr[:, :, 2] + 32)
    )
    red_ratio = float(red_mask.mean())
    colorfulness = float(
        (arr[:, :, 0].std() + arr[:, :, 1].std() + arr[:, :, 2].std()) / 3
    )

    patch = max(8, min(32, width // 20, height // 20))
    corners = np.concatenate(
        [
            arr[:patch, :patch].reshape(-1, 3),
            arr[:patch, -patch:].reshape(-1, 3),
            arr[-patch:, :patch].reshape(-1, 3),
            arr[-patch:, -patch:].reshape(-1, 3),
        ]
    )
    background = np.median(corners, axis=0)
    distance = np.sqrt(((arr - background) ** 2).sum(axis=2))
    mask = distance > 34
    color_bbox = _content_bbox(mask)
    bbox = _edge_bbox(gray) or color_bbox
    coverage = float(mask.mean())
    center = mask[
        int(height * 0.18) : int(height * 0.84),
        int(width * 0.16) : int(width * 0.84),
    ]
    center_bias = float(center.mean() / coverage) if coverage > 1e-5 else 1.0
    bx1, by1, bx2, by2 = bbox
    content_ratio = ((bx2 - bx1) * (by2 - by1)) / max(1, width * height)

    features = ImageFeatures(
        width=width,
        height=height,
        brightness=float(gray.mean()),
        contrast=float(gray.std()),
        edge_density=edge_density,
        white_ratio=white_ratio,
        dark_ratio=dark_ratio,
        red_ratio=red_ratio,
        colorfulness=colorfulness,
        content_ratio=content_ratio,
        center_bias=center_bias,
        bg_distance=float(distance.mean()),
        bbox=bbox,
    )
    return features, arr


def analyze_screenshot(
    image_path: str | Path,
    *,
    page_url: str = "",
    status: int = 0,
    title: str = "",
    has_password: bool = False,
    input_count: int = 0,
    error_hint: bool = False,
) -> ImageAnalysis:
    image_path = Path(image_path)
    features, arr = extract_features(image_path)
    title_hint = bool(LOGIN_WORDS.search(title or "") or LOGIN_WORDS.search(page_url or ""))
    textual_error = bool(
        error_hint or ERROR_WORDS.search(title or "") or status >= 500
    )

    error_score = 0.0
    error_reasons: list[str] = []
    if status >= 500:
        error_score += 0.44
        error_reasons.append(f"HTTP {status} 服务端错误")
    elif status >= 400:
        error_score += 0.28
        error_reasons.append(f"HTTP {status} 异常响应")
    if textual_error:
        error_score += 0.28
        error_reasons.append("页面文本包含错误/异常特征")
    if features.edge_density < 0.11:
        error_score += 0.08
        error_reasons.append("页面布局稀疏、有效内容较少")
    if features.white_ratio > 0.52:
        error_score += 0.06
        error_reasons.append("大面积浅色留白")
    if features.content_ratio < 0.55:
        error_score += 0.05
        error_reasons.append("内容集中且占屏比例偏低")
    if features.red_ratio > 0.0006:
        error_score += 0.08
        error_reasons.append("检测到红色警示文字区域")
    if features.center_bias > 1.25:
        error_score += 0.04
        error_reasons.append("视觉元素集中于页面中部")
    error_score = min(0.98, error_score)

    login_score = 0.0
    login_reasons: list[str] = []
    if has_password:
        login_score += 0.56
        login_reasons.append("页面包含密码输入框")
    if input_count >= 2:
        login_score += 0.10
        login_reasons.append(f"页面包含 {input_count} 个表单输入项")
    if title_hint:
        login_score += 0.11
        login_reasons.append("标题/路径包含登录语义")
    card_like = (
        features.center_bias > 1.10
        and features.content_ratio < 0.78
        and features.edge_density > 0.018
    )
    if card_like:
        login_score += 0.12
        login_reasons.append("检测到居中卡片式内容区域")
    if 0.20 < features.brightness < 0.95 and features.contrast > 24:
        login_score += 0.05
        login_reasons.append("前景/背景对比清晰")
    login_score = min(0.98, login_score)

    if error_score >= 0.60:
        label = "error"
        label_text = "疑似错误页面"
        confidence = error_score
        reasons = error_reasons
    elif login_score >= 0.58:
        label = "login"
        label_text = "疑似登录页面"
        confidence = login_score
        reasons = login_reasons
    else:
        label = "normal"
        label_text = "普通页面"
        confidence = max(error_score, login_score, 0.0)
        reasons = ["未同时命中错误页与登录框的视觉/文本特征"]

    if label in ("login", "error"):
        # Prefer a rectangular light card boundary over the broader edge block.
        gray = arr.mean(axis=2)
        card_bbox = _bright_card_bbox(gray)
        if card_bbox:
            features.bbox = card_bbox
            width = max(1, features.width)
            height = max(1, features.height)
            features.content_ratio = (
                (card_bbox[2] - card_bbox[0]) * (card_bbox[3] - card_bbox[1])
            ) / (width * height)

    annotated = _annotate(image_path, features, label, label_text, confidence)
    return ImageAnalysis(
        label=label,
        label_text=label_text,
        confidence=round(confidence, 3),
        reasons=reasons,
        features=features.as_dict(),
        annotated_path=str(annotated) if annotated is not None else "",
    )


def _annotate(
    image_path: Path,
    features: ImageFeatures,
    label: str,
    label_text: str,
    confidence: float,
) -> Path | None:
    if label == "normal":
        return None
    with Image.open(image_path) as source:
        image = source.convert("RGB")
    draw = ImageDraw.Draw(image)
    title_font = _safe_font(22, True)
    small_font = _safe_font(15)
    x1, y1, x2, y2 = features.bbox
    color = "#e45757" if label == "error" else "#e0a025"
    if x1 == 0 and y1 == 0 and x2 >= features.width and y2 >= features.height:
        x1, y1, x2, y2 = 34, 100, features.width - 34, features.height - 36
    draw.rectangle((x1, y1, x2, y2), outline=color, width=4)
    banner = f"{label_text}  ·  置信度 {confidence * 100:.0f}%"
    banner_width = max(320, int(draw.textlength(banner, font=title_font)) + 36)
    draw.rounded_rectangle(
        (18, 18, 18 + banner_width, 76), radius=10, fill=color
    )
    draw.text((34, 30), banner, font=title_font, fill="#ffffff")
    draw.text(
        (20, 86),
        "VulnLite 图像辅助识别 · 矩形为候选内容区域",
        font=small_font,
        fill=color,
    )
    out = image_path.with_name(image_path.stem + "_annotated.png")
    image.save(out, "PNG")
    return out
