"""Application paths and small configuration helpers."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


APP_NAME = "VulnLite"
APP_VERSION = "1.0.0"


def _default_data_root() -> Path:
    override = os.environ.get("VULNLITE_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()
    if os.name == "nt":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / APP_NAME
    return Path.home() / f".{APP_NAME.lower()}"


def resource_path(relative: str) -> Path:
    """Resolve a bundled resource both from source and a PyInstaller bundle."""
    import sys

    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / relative


@dataclass
class AppPaths:
    root: Path = field(default_factory=_default_data_root)

    def __post_init__(self) -> None:
        self.root = Path(self.root)

    @property
    def targets_file(self) -> Path:
        return self.root / "targets.json"

    @property
    def settings_file(self) -> Path:
        return self.root / "settings.json"

    @property
    def scans_dir(self) -> Path:
        return self.root / "scans"

    @property
    def reports_dir(self) -> Path:
        return self.root / "reports"

    @property
    def screenshots_dir(self) -> Path:
        return self.root / "screenshots"

    @property
    def log_file(self) -> Path:
        return self.root / "vulnlite.log"

    def ensure(self) -> "AppPaths":
        for path in (
            self.root,
            self.scans_dir,
            self.reports_dir,
            self.screenshots_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)
        return self


# Reasonable, non-destructive defaults.
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0 Safari/537.36 VulnLite/1.0 (authorized-assessment)"
)

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445,
    1433, 1521, 2049, 2375, 3000, 3306, 3389, 5432, 5900, 6379,
    8000, 8080, 8443, 8888, 9000, 9200, 27017,
]

WEB_PORTS = [80, 443, 3000, 5000, 7001, 8000, 8080, 8443, 8888, 9000, 9443]

TOP_100_PORTS = sorted(set(COMMON_PORTS + [
    7, 9, 13, 19, 26, 37, 49, 67, 68, 69, 70, 79, 81, 88, 98, 106, 109,
    111, 113, 119, 125, 138, 144, 146, 161, 163, 179, 199, 211, 212, 222,
    254, 255, 256, 259, 264, 280, 301, 306, 311, 340, 366, 406, 407, 416,
    417, 425, 427, 444, 458, 464, 465, 481, 497, 500, 512, 513, 514, 515,
    524, 541, 548, 554, 563, 587, 593, 616, 617, 625, 631, 636, 646, 648,
    666, 667, 668, 683, 687, 691, 700, 705, 711, 714, 720, 722, 726, 749,
    765, 777, 783, 787, 800, 801, 808, 843, 873, 880, 888, 898, 900, 901,
    902, 903, 911, 912, 981, 987, 990, 992, 993, 995, 999, 1000, 1001,
    1002, 1007, 1009, 1010, 1011, 1021, 1022, 1023, 1024, 1025, 1026,
    1027, 1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037,
    1038, 1039, 1040, 1041, 1042, 1043, 1044, 1045, 1046, 1047, 1048,
    1049, 1050, 1051, 1052, 1053, 1054, 1055, 1056, 1057, 1058, 1059,
    1060, 1061, 1062, 1063, 1064, 1065, 1066, 1067, 1068, 1069, 1070,
    1071, 1072, 1073, 1074, 1075, 1076, 1077, 1078, 1079, 1080, 1081,
    1082, 1083, 1084, 1085, 1086, 1087, 1088, 1089, 1090, 1091, 1092,
    1093, 1094, 1095, 1096, 1097, 1098, 1099, 1100, 1102, 1104, 1105,
    1106, 1107, 1108, 1110, 1111, 1112, 1113, 1114, 1117, 1119, 1121,
]))

PORT_PRESETS = {
    "web": ("Web 常用", WEB_PORTS),
    "common": ("常用端口", COMMON_PORTS),
    "top100": ("Top 100", TOP_100_PORTS[:100]),
}


def browser_candidates() -> list[Path]:
    """Return common headless-capable browser locations on Windows."""
    candidates: list[Path] = []
    override = os.environ.get("VULNLITE_BROWSER")
    if override:
        candidates.append(Path(override))
    if os.name == "nt":
        roots = [
            os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
            os.environ.get("PROGRAMFILES", r"C:\Program Files"),
            os.environ.get("LOCALAPPDATA", ""),
        ]
        rels = [
            r"Microsoft\Edge\Application\msedge.exe",
            r"Google\Chrome\Application\chrome.exe",
            r"Microsoft\Edge Dev\Application\msedge.exe",
            r"Microsoft\Edge Beta\Application\msedge.exe",
        ]
        for root in roots:
            if not root:
                continue
            for rel in rels:
                candidates.append(Path(root) / rel)
    else:
        for name in ("microsoft-edge", "google-chrome", "chromium", "chromium-browser"):
            from shutil import which

            found = which(name)
            if found:
                candidates.append(Path(found))
    return candidates


def find_browser() -> Path | None:
    for candidate in browser_candidates():
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None
