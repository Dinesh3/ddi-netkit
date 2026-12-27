import copy
import secrets
import threading
from datetime import datetime, timezone

_lock = threading.RLock()
_scans = {}
_monitors = {}
_alerts = []
_next_alert_id = 1
MAX_SCANS = 500
MAX_ALERTS = 500


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def reset():
    global _next_alert_id
    with _lock:
        _scans.clear()
        _monitors.clear()
        _alerts.clear()
        _next_alert_id = 1


def save_scan(kind, target, result):
    scan_id = secrets.token_urlsafe(12)
    with _lock:
        _scans[scan_id] = {
            "id": scan_id,
            "created_at": timestamp(),
            "kind": kind,
            "target": target,
            "result": copy.deepcopy(result),
        }
        while len(_scans) > MAX_SCANS:
            oldest = min(_scans, key=lambda key: _scans[key]["created_at"])
            del _scans[oldest]
    return scan_id


def list_scans(limit=50):
    with _lock:
        scans = sorted(_scans.values(), key=lambda row: row["created_at"], reverse=True)
        return [
            {key: scan[key] for key in ("id", "created_at", "kind", "target")}
            for scan in scans[:limit]
        ]


def get_scan(scan_id):
    with _lock:
        scan = _scans.get(scan_id)
        return copy.deepcopy(scan) if scan is not None else None


def create_monitor(kind, target, record_type, interval_seconds):
    monitor_id = secrets.token_urlsafe(9)
    with _lock:
        if len(_monitors) >= 100:
            raise ValueError("A maximum of 100 monitors is supported")
        _monitors[monitor_id] = {
            "id": monitor_id,
            "created_at": timestamp(),
            "kind": kind,
            "target": target,
            "record_type": record_type,
            "interval_seconds": interval_seconds,
            "last_run": None,
            "last_status": None,
            "last_result": None,
        }
        return copy.deepcopy(_monitors[monitor_id])


def get_monitor(monitor_id):
    with _lock:
        monitor = _monitors.get(monitor_id)
        return copy.deepcopy(monitor) if monitor is not None else None


def list_monitors():
    with _lock:
        monitors = sorted(
            _monitors.values(), key=lambda row: row["created_at"], reverse=True
        )
        return copy.deepcopy(monitors)


def due_monitors(now=None):
    now = now or datetime.now(timezone.utc)
    monitors = list_monitors()
    due = []
    for monitor in monitors:
        if monitor["last_run"] is None:
            due.append(monitor)
            continue
        elapsed = (now - datetime.fromisoformat(monitor["last_run"])).total_seconds()
        if elapsed >= monitor["interval_seconds"]:
            due.append(monitor)
    return due


def record_monitor_result(monitor_id, status, result):
    global _next_alert_id
    with _lock:
        monitor = _monitors.get(monitor_id)
        if monitor is None:
            return
        previous_status = monitor["last_status"]
        old_comparison = dict(monitor["last_result"] or {})
        new_comparison = dict(result)
        if monitor["kind"] == "ssl":
            old_comparison.pop("daysLeft", None)
            new_comparison.pop("daysLeft", None)
        changed = previous_status != status or old_comparison != new_comparison
        if (previous_status is None and status in ("down", "warning")) or (
            previous_status is not None and changed
        ):
            reason = (
                f"status changed to {status}"
                if previous_status != status
                else "monitored result changed"
            )
            _alerts.append({
                "id": _next_alert_id,
                "monitor_id": monitor_id,
                "created_at": timestamp(),
                "message": f"{monitor['kind']} monitor for {monitor['target']}: {reason}",
                "kind": monitor["kind"],
                "target": monitor["target"],
            })
            if len(_alerts) > MAX_ALERTS:
                del _alerts[0]
            _next_alert_id += 1
        monitor.update(
            last_run=timestamp(),
            last_status=status,
            last_result=copy.deepcopy(result),
        )


def list_alerts(limit=50):
    with _lock:
        alerts = sorted(_alerts, key=lambda row: row["created_at"], reverse=True)
        return copy.deepcopy(alerts[:limit])


def delete_monitor(monitor_id):
    with _lock:
        if _monitors.pop(monitor_id, None) is None:
            return False
        _alerts[:] = [alert for alert in _alerts if alert["monitor_id"] != monitor_id]
        return True
