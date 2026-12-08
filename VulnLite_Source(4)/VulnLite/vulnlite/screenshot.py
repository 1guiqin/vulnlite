"""Headless-browser screenshot automation with a local rendered fallback."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from .config import find_browser


@dataclass
class CaptureResult:
    path: Path
    fallback: bool
    browser: str = ""
    error: str = ""
    width: int = 0
    height: int = 0


def _font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    names = ["msyhbd.ttc", "msyh.ttc"] if bold else ["msyh.ttc", "simhei.ttf"]
    for name in names:
        for root in (Path(r"C:\Windows\Fonts"), Path("/usr/share/fonts")):
            path = root / name
            if path.is_file():
                try:
                    return ImageFont.truetype(str(path), size)
                except OSError:
                    pass
    return ImageFont.load_default()


def _wrap_text(
    draw: ImageDraw.ImageDraw, text: str, font: ImageFont.ImageFont, width: int
) -> list[str]:
    lines: list[str] = []
    current = ""
    for char in text:
        trial = current + char
        if draw.textlength(trial, font=font) > width:
            lines.append(current)
            current = char
        else:
            current = trial
        if len(lines) >= 8:
            break
    if current:
        lines.append(current)
    return lines


def render_fallback(
    url: str,
    title: str,
    status: int,
    destination: Path,
    *,
    reason: str = "",
) -> CaptureResult:
    destination.parent.mkdir(parents=True, exist_ok=True)
    width, height = 1280, 800
    image = Image.new("RGB", (width, height), "#f3f6fb")
    draw = ImageDraw.Draw(image)
    # Browser chrome.
    draw.rounded_rectangle((28, 24, width - 28, height - 28), radius=18, fill="#ffffff")
    draw.rectangle((28, 24, width - 28, 92), fill="#e9eef7")
    for index, color in enumerate(("#ff7b72", "#f5c451", "#4cc38a")):
        cx = 54 + index * 22
        draw.ellipse((cx - 6, 51, cx + 6, 63), fill=color)
    draw.rounded_rectangle((144, 42, width - 54, 76), radius=12, fill="#ffffff")
    draw.text((162, 50), (url or "")[:110], font=_font(16), fill="#53627a")
    draw.text((64, 126), title or "未命名页面", font=_font(32, bold=True), fill="#16243b")
    draw.text(
        (64, 174),
        f"HTTP {status or '—'}   ·   VulnLite 页面取证",
        font=_font(16),
        fill="#7a8aa3",
    )
    draw.rounded_rectangle((64, 224, width - 64, 320), radius=14, fill="#f1f6ff")
    draw.text(
        (86, 244),
        "浏览器截图不可用，当前为页面结构降级渲染",
        font=_font(19, bold=True),
        fill="#2b5f9e",
    )
    message = reason or "未找到 Edge / Chrome 无头浏览器，或截图进程超时。"
    draw.text((86, 279), message[:100], font=_font(14), fill="#5d7290")
    # Skeleton content to convey a page rather than pretending to be a screenshot.
    y = 360
    for index, line_width in enumerate((780, 1030, 920, 660, 1080, 840)):
        draw.rounded_rectangle(
            (64, y, 64 + line_width, y + 15), radius=7, fill="#e3e9f2"
        )
        y += 42 if index != 2 else 58
    draw.text((64, height - 84), "FALLBACK RENDER", font=_font(12, bold=True), fill="#a3b0c4")
    image.save(destination, "PNG")
    return CaptureResult(
        path=destination,
        fallback=True,
        error=reason,
        width=width,
        height=height,
    )


class ScreenshotCapture:
    def __init__(self, browser_path: Path | None = None, timeout: float = 24.0):
        self.browser = browser_path or find_browser()
        self.timeout = max(6.0, float(timeout))

    @property
    def available(self) -> bool:
        return bool(self.browser and self.browser.is_file())

    @property
    def browser_name(self) -> str:
        return self.browser.name if self.browser else "未检测到浏览器"

    def capture(
        self,
        url: str,
        destination: Path,
        *,
        title: str = "",
        status: int = 0,
        fallback_reason: str = "",
    ) -> CaptureResult:
        destination.parent.mkdir(parents=True, exist_ok=True)
        if self.available:
            result = self._capture_browser(
                url, destination, title=title, status=status
            )
            if result is not None:
                return result
        return render_fallback(
            url,
            title,
            status,
            destination,
            reason=fallback_reason
            or ("未检测到可用的 Edge / Chrome" if not self.available else "无头浏览器截图失败"),
        )

    def _capture_browser(
        self, url: str, destination: Path, *, title: str = "", status: int = 0
    ) -> CaptureResult | None:
        if not self.browser:
            return None
        destination = destination.resolve()
        try:
            if destination.exists():
                destination.unlink()
        except OSError:
            pass
        profile = Path(tempfile.mkdtemp(prefix="vulnlite-browser-"))
        args = [
            str(self.browser),
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--mute-audio",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-features=Translate,MediaRouter,OptimizationHints",
            "--ignore-certificate-errors",
            "--force-device-scale-factor=1",
            "--window-size=1280,800",
            f"--user-data-dir={profile}",
            "--virtual-time-budget=5000",
            f"--screenshot={destination}",
            url,
        ]
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0
            )
        started = time.perf_counter()
        process: subprocess.Popen[bytes] | None = None
        error = ""
        try:
            process = subprocess.Popen(
                args,
                cwd=str(profile),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            try:
                process.wait(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                error = f"浏览器截图超时（{self.timeout:.0f}s）"
                self._terminate(process)
            if destination.is_file() and destination.stat().st_size > 1000:
                with Image.open(destination) as image:
                    width, height = image.size
                return CaptureResult(
                    path=destination,
                    fallback=False,
                    browser=self.browser_name,
                    width=width,
                    height=height,
                )
            if not error:
                error = "浏览器未生成截图文件"
        except OSError as exc:
            error = f"无法启动浏览器：{exc}"
        finally:
            if process is not None and process.poll() is None:
                self._terminate(process)
            shutil.rmtree(profile, ignore_errors=True)
        _ = time.perf_counter() - started
        return render_fallback(
            url,
            title,
            status,
            destination,
            reason=error or "无头浏览器截图失败",
        )

    @staticmethod
    def _terminate(process: subprocess.Popen[bytes]) -> None:
        try:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=6,
                    check=False,
                )
            else:
                process.kill()
        except Exception:
            try:
                process.kill()
            except Exception:
                pass
