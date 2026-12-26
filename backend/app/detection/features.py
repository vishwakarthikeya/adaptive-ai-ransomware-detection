import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Sequence
from app.models.entities import EndpointEvent

FEATURE_NAMES: List[str] = [
    "total_events",
    "create_count",
    "modify_count",
    "rename_count",
    "delete_count",
    "unique_files",
    "unique_extensions",
    "events_per_second",
    "burst_frequency",
    "rename_to_modify_ratio",
    "delete_to_modify_ratio",
    "repeated_modify_ratio",
    "avg_file_size_bytes",
    "max_file_size_delta",
    "avg_entropy",
]


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_window_signature(endpoint_id: str, event_ids: Sequence[int]) -> str:
    joined = ",".join(str(eid) for eid in sorted(event_ids))
    raw = f"{endpoint_id}:{joined}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def extract_window_features(
    events: Sequence[EndpointEvent],
    window_seconds: int = 30,
    min_events: int = 3,
    endpoint_id: str = "all",
) -> Dict[str, Any]:
    """Extract aggregated behavioural features over a sequence of EndpointEvents."""
    if not events:
        empty_features = {name: 0.0 for name in FEATURE_NAMES}
        return {
            "features": empty_features,
            "event_ids": [],
            "window_signature": compute_window_signature(endpoint_id, []),
            "sufficient_data": False,
        }

    # Deduplicate identical event IDs if any
    unique_events_map = {evt.id: evt for evt in events}
    ordered = sorted(unique_events_map.values(), key=lambda e: (_ensure_utc(e.timestamp), e.id))

    total_events = len(ordered)
    create_count = sum(1 for e in ordered if e.event_type == "file_created")
    modify_count = sum(1 for e in ordered if e.event_type == "file_modified")
    rename_count = sum(1 for e in ordered if e.event_type in ("file_renamed", "file_moved"))
    delete_count = sum(1 for e in ordered if e.event_type == "file_deleted")

    file_paths = {e.file_path for e in ordered if e.file_path}
    extensions = {e.file_extension.lower() for e in ordered if e.file_extension}

    unique_files = len(file_paths)
    unique_extensions = len(extensions)

    timestamps = [_ensure_utc(e.timestamp).timestamp() for e in ordered]
    span = max(timestamps[-1] - timestamps[0], 1.0)
    effective_span = min(max(span, 1.0), float(max(window_seconds, 1)))
    events_per_second = round(total_events / effective_span, 4)

    # Burst frequency: max number of events occurring within any 2-second sub-window
    burst_frequency = 0
    left = 0
    for right in range(total_events):
        while timestamps[right] - timestamps[left] > 2.0:
            left += 1
        burst_frequency = max(burst_frequency, right - left + 1)

    denom_modify = max(modify_count, 1)
    rename_to_modify_ratio = round(rename_count / denom_modify, 4)
    delete_to_modify_ratio = round(delete_count / denom_modify, 4)
    repeated_modify_ratio = round(modify_count / max(unique_files, 1), 4) if modify_count > 0 else 0.0

    sizes = [float(e.file_size_bytes) for e in ordered if e.file_size_bytes is not None]
    avg_file_size_bytes = round(sum(sizes) / len(sizes), 2) if sizes else 0.0
    max_file_size_delta = round(max(sizes) - min(sizes), 2) if len(sizes) >= 2 else 0.0

    entropies = [float(e.entropy) for e in ordered if e.entropy is not None]
    avg_entropy = round(sum(entropies) / len(entropies), 4) if entropies else 0.0

    features = {
        "total_events": float(total_events),
        "create_count": float(create_count),
        "modify_count": float(modify_count),
        "rename_count": float(rename_count),
        "delete_count": float(delete_count),
        "unique_files": float(unique_files),
        "unique_extensions": float(unique_extensions),
        "events_per_second": float(events_per_second),
        "burst_frequency": float(burst_frequency),
        "rename_to_modify_ratio": float(rename_to_modify_ratio),
        "delete_to_modify_ratio": float(delete_to_modify_ratio),
        "repeated_modify_ratio": float(repeated_modify_ratio),
        "avg_file_size_bytes": float(avg_file_size_bytes),
        "max_file_size_delta": float(max_file_size_delta),
        "avg_entropy": float(avg_entropy),
    }

    event_ids = [e.id for e in ordered]
    return {
        "features": features,
        "event_ids": event_ids,
        "window_signature": compute_window_signature(endpoint_id, event_ids),
        "sufficient_data": total_events >= min_events,
    }
