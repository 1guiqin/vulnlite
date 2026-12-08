"""QThread wrapper around the synchronous scan engine."""

from __future__ import annotations

import threading
import traceback

from PyQt5.QtCore import QThread, pyqtSignal

from ..config import AppPaths
from ..engine import ScanEngine
from ..models import ScanOptions, Target
from ..models import short_id


class ScanWorker(QThread):
    # Do not name this signal `event`: QObject.event() is a native virtual that
    # Qt calls internally, and shadowing it breaks the worker's event dispatch.
    scan_event = pyqtSignal(str, object)
    completed = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(
        self,
        options: ScanOptions,
        targets: list[Target],
        paths: AppPaths,
        parent=None,
    ):
        super().__init__(parent)
        self.options = options
        self.targets = targets
        self.paths = paths
        self.session_id = short_id("B")
        self.cancel_event = threading.Event()

    def run(self) -> None:
        try:
            engine = ScanEngine(
                self.options,
                paths=self.paths,
                event_callback=lambda kind, data: self.scan_event.emit(kind, data),
                cancel=self.cancel_event,
                session_id=self.session_id,
            )
            bundle = engine.scan(self.targets)
        except Exception:
            self.failed.emit(traceback.format_exc())
            return
        self.completed.emit(bundle)

    def cancel(self) -> None:
        self.cancel_event.set()
