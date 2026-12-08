"""Local persistence: targets, scan history and small preferences."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .config import AppPaths
from .models import ScanBundle, Target, now_iso


def read_json(path: Path, default: Any) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError, TypeError):
        return default


def write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        try:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
        except OSError:
            pass


class TargetStore:
    def __init__(self, paths: AppPaths):
        self.paths = paths
        self.paths.ensure()

    def load(self) -> list[Target]:
        raw = read_json(self.paths.targets_file, {"version": 1, "targets": []})
        items = raw.get("targets", []) if isinstance(raw, dict) else raw
        targets: list[Target] = []
        seen: set[str] = set()
        for item in items if isinstance(items, list) else []:
            try:
                target = Target.from_dict(item)
            except (TypeError, ValueError):
                continue
            if not target.host or target.canonical in seen:
                continue
            seen.add(target.canonical)
            targets.append(target)
        return targets

    def save(self, targets: list[Target]) -> None:
        write_json_atomic(
            self.paths.targets_file,
            {
                "version": 1,
                "updated_at": now_iso(),
                "targets": [t.to_dict() for t in targets],
            },
        )


class ScanHistory:
    def __init__(self, paths: AppPaths):
        self.paths = paths
        self.paths.scans_dir.mkdir(parents=True, exist_ok=True)

    def _file(self, bundle_id: str) -> Path:
        safe = "".join(c for c in bundle_id if c.isalnum() or c in "-_")
        return self.paths.scans_dir / f"{safe}.json"

    def save(self, bundle: ScanBundle) -> Path:
        path = self._file(bundle.bundle_id)
        write_json_atomic(path, bundle.to_dict())
        self._prune(keep=30)
        return path

    def load(self, bundle_id: str) -> ScanBundle | None:
        path = self._file(bundle_id)
        raw = read_json(path, None)
        if not isinstance(raw, dict):
            return None
        try:
            return ScanBundle.from_dict(raw)
        except (TypeError, ValueError, KeyError):
            return None

    def list(self, limit: int = 30) -> list[dict[str, Any]]:
        entries: list[tuple[float, dict[str, Any]]] = []
        for path in self.paths.scans_dir.glob("*.json"):
            try:
                raw = read_json(path, None)
                if not isinstance(raw, dict):
                    continue
                results = raw.get("results") or []
                targets = [
                    (r.get("target") or {}).get("url", "")
                    for r in results
                    if isinstance(r, dict)
                ]
                findings = sum(
                    len(r.get("findings") or []) for r in results if isinstance(r, dict)
                )
                high = sum(
                    1
                    for r in results
                    for f in (r.get("findings") or [])
                    if isinstance(f, dict) and f.get("risk_level") == "high"
                )
                entries.append(
                    (
                        path.stat().st_mtime,
                        {
                            "bundle_id": raw.get("bundle_id", path.stem),
                            "started_at": raw.get("started_at", ""),
                            "finished_at": raw.get("finished_at", ""),
                            "targets": targets,
                            "target_count": len(targets),
                            "finding_count": findings,
                            "high_count": high,
                            "risk_level": self._overall_risk(results),
                        },
                    ),
                )
            except (OSError, ValueError, TypeError):
                continue
        entries.sort(key=lambda item: item[0], reverse=True)
        return [item[1] for item in entries[:limit]]

    @staticmethod
    def _overall_risk(results: list[Any]) -> str:
        order = {"high": 3, "medium": 2, "low": 1, "info": 0}
        levels = [
            (r.get("risk_level") or "info")
            for r in results
            if isinstance(r, dict)
        ]
        return max(levels, key=lambda level: order.get(level, 0)) if levels else "info"

    def _prune(self, keep: int) -> None:
        files = []
        for path in self.paths.scans_dir.glob("*.json"):
            try:
                files.append((path.stat().st_mtime, path))
            except OSError:
                continue
        files.sort(reverse=True)
        for _, path in files[keep:]:
            try:
                path.unlink()
            except OSError:
                pass


class SettingsStore:
    DEFAULTS: dict[str, Any] = {
        "last_report_dir": "",
        "auto_report": False,
        "report_format": "md",
        "window_geometry": "",
    }

    def __init__(self, paths: AppPaths):
        self.paths = paths

    def load(self) -> dict[str, Any]:
        raw = read_json(self.paths.settings_file, {})
        data = dict(self.DEFAULTS)
        if isinstance(raw, dict):
            data.update(raw)
        return data

    def save(self, data: dict[str, Any]) -> None:
        write_json_atomic(self.paths.settings_file, data)


def default_report_dir(paths: AppPaths) -> Path:
    return paths.reports_dir


def human_size(num: int | float) -> str:
    value = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def ensure_directory(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def copy_tree_if_needed(source: Path, destination: Path) -> None:
    if not source.exists():
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    if source.resolve() != destination.resolve():
        shutil.copy2(source, destination)
