import socket
from typing import Any, Dict, Optional
import psutil


def get_host_metadata() -> Dict[str, Optional[str]]:
    """Return safe endpoint identifier and hostname without sensitive details."""
    try:
        hostname = socket.gethostname()
    except Exception:
        hostname = "unknown-host"
    return {
        "endpoint_id": f"local-{hostname}".lower()[:128],
        "hostname": hostname[:255],
    }


def get_current_process_metadata() -> Dict[str, Any]:
    """Collect limited metadata for the current process safely via psutil."""
    try:
        proc = psutil.Process()
        with proc.oneshot():
            return {
                "process_name": proc.name(),
                "process_id": proc.pid,
                "cpu_percent": psutil.cpu_percent(interval=None),
            }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return {
            "process_name": None,
            "process_id": None,
            "cpu_percent": None,
        }
