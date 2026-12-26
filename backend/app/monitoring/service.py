import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from app.core.config import BACKEND_DIR, PROJECT_ROOT, settings
from app.monitoring.telemetry_collector import SubmitCallback, TelemetryCollector
from app.utils.exceptions import AppException
from app.utils.logger import logger


class SandboxEventHandler(FileSystemEventHandler):
    """Watchdog event handler that forwards file events to TelemetryCollector."""

    def __init__(self, collector: TelemetryCollector) -> None:
        super().__init__()
        self.collector = collector

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.collector.record_fs_event("file_created", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.collector.record_fs_event("file_modified", event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.collector.record_fs_event("file_deleted", event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.collector.record_fs_event(
                "file_renamed", event.src_path, dest_path=event.dest_path
            )


class MonitoringService:
    """Manages the lifecycle of the Watchdog file-system observer."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._observer: Optional[Observer] = None
        self._collector: Optional[TelemetryCollector] = None
        self._watch_dir: Optional[Path] = None
        self._started_at: Optional[datetime] = None
        self._last_error: Optional[str] = None

    def is_active(self) -> bool:
        with self._lock:
            return self._observer is not None and self._observer.is_alive()

    def _sanitize_watch_dir(self, path: Optional[Path]) -> Optional[str]:
        if path is None:
            return None
        try:
            return path.resolve().relative_to(PROJECT_ROOT.resolve()).as_posix()
        except Exception:
            return path.name

    def start(
        self,
        watch_dir: Optional[str] = None,
        submit_fn: Optional[SubmitCallback] = None,
    ) -> dict:
        with self._lock:
            if self._observer is not None and self._observer.is_alive():
                raise AppException(
                    "Monitoring service is already running.",
                    status_code=409,
                    code="MONITORING_ALREADY_RUNNING",
                )

            raw_dir = watch_dir or settings.MONITORING_SANDBOX_DIR
            target = Path(raw_dir)
            if not target.is_absolute():
                base = PROJECT_ROOT if watch_dir else BACKEND_DIR
                target = (base / target).resolve()
            else:
                target = target.resolve()

            if not target.exists():
                self._last_error = "Monitored directory does not exist."
                raise AppException(
                    "Monitored directory does not exist.",
                    status_code=400,
                    code="MONITOR_DIR_NOT_FOUND",
                )
            if not target.is_dir():
                self._last_error = "Monitored path is not a directory."
                raise AppException(
                    "Monitored path is not a directory.",
                    status_code=400,
                    code="MONITOR_PATH_NOT_DIR",
                )
            if not os.access(target, os.R_OK):
                self._last_error = "Insufficient permissions to read monitored directory."
                raise AppException(
                    "Insufficient permissions to read monitored directory.",
                    status_code=403,
                    code="MONITOR_PERMISSION_DENIED",
                )

            collector = TelemetryCollector(watch_root=target, submit_fn=submit_fn)
            handler = SandboxEventHandler(collector)
            observer = Observer()
            observer.schedule(handler, str(target), recursive=True)

            collector.start()
            observer.start()

            self._observer = observer
            self._collector = collector
            self._watch_dir = target
            self._started_at = datetime.now(timezone.utc)
            self._last_error = None

            logger.info("Monitoring started on sandbox directory: %s", self._sanitize_watch_dir(target))
            return self._status_unlocked()

    def stop(self) -> dict:
        with self._lock:
            observer = self._observer
            collector = self._collector
            self._observer = None

        if observer is not None:
            try:
                observer.stop()
                observer.join(timeout=5.0)
            except Exception as exc:
                logger.warning("Error stopping Watchdog observer: %s", exc)

        if collector is not None:
            collector.stop(drain_timeout=3.0)

        with self._lock:
            if observer is not None:
                logger.info("Monitoring stopped.")
            return self._status_unlocked()

    def _status_unlocked(self) -> dict:
        active = self._observer is not None and self._observer.is_alive()
        collector = self._collector
        return {
            "monitoring_active": active,
            "watch_dir": self._sanitize_watch_dir(self._watch_dir) or self._sanitize_watch_dir(Path(settings.MONITORING_SANDBOX_DIR)),
            "started_at": self._started_at if active else None,
            "events_captured": collector.events_captured if collector else 0,
            "events_submitted": collector.events_submitted if collector else 0,
            "events_failed": collector.events_failed if collector else 0,
            "last_event_at": collector.last_event_at if collector else None,
            "last_error": (collector.last_error if collector and collector.last_error else self._last_error),
        }

    def get_status(self) -> dict:
        with self._lock:
            return self._status_unlocked()


monitoring_service = MonitoringService()
