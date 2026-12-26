import queue
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Deque, Dict, Optional
import httpx
from app.core.config import settings
from app.monitoring.process_info import get_current_process_metadata, get_host_metadata
from app.schemas.telemetry import EndpointEventCreate
from app.utils.logger import logger


SubmitCallback = Callable[[EndpointEventCreate], bool]


class HttpTelemetrySubmitter:
    """Submits EndpointEventCreate payloads to POST /api/v1/events with retries."""

    def __init__(
        self,
        events_url: Optional[str] = None,
        timeout: float = 5.0,
        max_retries: int = 3,
        retry_backoff: float = 0.5,
        client: Optional[httpx.Client] = None,
    ) -> None:
        self.events_url = events_url or (
            f"http://{settings.HOST}:{settings.PORT}{settings.API_V1_PREFIX}/events"
        )
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_backoff = retry_backoff
        self._external_client = client

    def __call__(self, event: EndpointEventCreate) -> bool:
        payload = event.model_dump(mode="json")
        for attempt in range(1, self.max_retries + 1):
            try:
                if self._external_client is not None:
                    resp = self._external_client.post(self.events_url, json=payload, timeout=self.timeout)
                else:
                    with httpx.Client(timeout=self.timeout) as client:
                        resp = client.post(self.events_url, json=payload)

                if resp.status_code in (200, 201):
                    return True
                logger.warning(
                    "Telemetry submission returned status %s on attempt %d/%d",
                    resp.status_code,
                    attempt,
                    self.max_retries,
                )
            except Exception as exc:
                logger.warning(
                    "Telemetry submission failed on attempt %d/%d: %s",
                    attempt,
                    self.max_retries,
                    exc,
                )

            if attempt < self.max_retries:
                time.sleep(self.retry_backoff * attempt)
        return False


class TelemetryCollector:
    """Builds, batches, and submits structured behavioural telemetry events."""

    def __init__(
        self,
        watch_root: Path,
        submit_fn: Optional[SubmitCallback] = None,
        batch_size: int = 10,
        flush_interval: float = 0.25,
    ) -> None:
        self.watch_root = watch_root.resolve()
        self.submit_fn = submit_fn or HttpTelemetrySubmitter()
        self.batch_size = batch_size
        self.flush_interval = flush_interval

        self._queue: queue.Queue[EndpointEventCreate] = queue.Queue(maxsize=2000)
        self._stop_event = threading.Event()
        self._worker: Optional[threading.Thread] = None
        self._recent_timestamps: Deque[float] = deque(maxlen=200)
        self._lock = threading.Lock()

        self.events_captured = 0
        self.events_submitted = 0
        self.events_failed = 0
        self.last_event_at: Optional[datetime] = None
        self.last_error: Optional[str] = None

        host_meta = get_host_metadata()
        self.endpoint_id = host_meta["endpoint_id"] or "local-endpoint"
        self.hostname = host_meta["hostname"]

    def start(self) -> None:
        if self._worker and self._worker.is_alive():
            return
        self._stop_event.clear()
        self._worker = threading.Thread(target=self._run_worker, daemon=True, name="telemetry-collector")
        self._worker.start()

    def stop(self, drain_timeout: float = 3.0) -> None:
        self._stop_event.set()
        if self._worker and self._worker.is_alive():
            self._worker.join(timeout=drain_timeout)

    def _safe_relative_path(self, file_path: str) -> str:
        try:
            resolved = Path(file_path).resolve()
            rel = resolved.relative_to(self.watch_root)
            return f"sandbox/{rel.as_posix()}"
        except Exception:
            return Path(file_path).name

    def _compute_rate_features(self) -> Dict[str, float]:
        now = time.monotonic()
        with self._lock:
            self._recent_timestamps.append(now)
            window_5s = sum(1 for ts in self._recent_timestamps if now - ts <= 5.0)
            window_1s = sum(1 for ts in self._recent_timestamps if now - ts <= 1.0)
        return {
            "events_last_1s": float(window_1s),
            "events_last_5s": float(window_5s),
            "events_per_sec_5s": round(window_5s / 5.0, 3),
        }

    def record_fs_event(
        self,
        event_type: str,
        src_path: str,
        dest_path: Optional[str] = None,
    ) -> EndpointEventCreate:
        path_obj = Path(dest_path or src_path)
        file_size: Optional[int] = None
        if event_type != "file_deleted" and path_obj.exists() and path_obj.is_file():
            try:
                file_size = path_obj.stat().st_size
            except OSError:
                file_size = None

        proc_meta = get_current_process_metadata()
        rate_features = self._compute_rate_features()
        now_utc = datetime.now(timezone.utc)

        details: Dict[str, object] = {"monitoring_source": "watchdog"}
        if dest_path:
            details["previous_path"] = self._safe_relative_path(src_path)

        event = EndpointEventCreate(
            endpoint_id=self.endpoint_id,
            hostname=self.hostname,
            event_type=event_type,
            process_name=proc_meta.get("process_name"),
            process_id=proc_meta.get("process_id"),
            file_path=self._safe_relative_path(dest_path or src_path),
            file_extension=path_obj.suffix[:32] if path_obj.suffix else None,
            file_size_bytes=file_size,
            entropy=None,
            behavioural_features=rate_features,
            details=details,
            timestamp=now_utc,
        )

        try:
            self._queue.put_nowait(event)
            with self._lock:
                self.events_captured += 1
                self.last_event_at = now_utc
        except queue.Full:
            with self._lock:
                self.events_failed += 1
                self.last_error = "Telemetry queue full; event dropped."
            logger.warning("Telemetry queue full; dropping event for %s", event.file_path)

        return event

    def _flush_batch(self, batch: list[EndpointEventCreate]) -> None:
        submitted_any = False
        for evt in batch:
            ok = self.submit_fn(evt)
            with self._lock:
                if ok:
                    self.events_submitted += 1
                    submitted_any = True
                else:
                    self.events_failed += 1
                    self.last_error = "Failed to submit telemetry event to backend."
        if submitted_any and settings.AUTO_ANALYZE_ENABLED and self.events_submitted >= settings.DETECTION_MIN_EVENTS:
            from app.detection.service import detection_service
            detection_service.schedule_background_analysis(endpoint_id=self.endpoint_id)

    def _run_worker(self) -> None:
        batch: list[EndpointEventCreate] = []
        last_flush = time.monotonic()

        while not self._stop_event.is_set() or not self._queue.empty():
            try:
                evt = self._queue.get(timeout=0.1)
                batch.append(evt)
                self._queue.task_done()
            except queue.Empty:
                pass

            now = time.monotonic()
            if batch and (
                len(batch) >= self.batch_size
                or (now - last_flush) >= self.flush_interval
                or self._stop_event.is_set()
            ):
                self._flush_batch(batch)
                batch.clear()
                last_flush = now
