"""Read-only process inventory and bounded continuous observation."""
import platform
import subprocess
import time
from threading import Event


def process_inventory():
    system = platform.system().lower()
    try:
        command = ["tasklist", "/FO", "CSV", "/NH"] if system == "windows" else ["ps", "-eo", "pid=,ppid=,user=,comm="]
        result = subprocess.run(command, capture_output=True, text=True, timeout=8, check=False)
        if result.returncode != 0:
            return {"available": False, "reason": result.stderr.strip() or "process listing failed"}
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        return {"available": True, "count": len(lines), "sample": lines[:100],
                "platform": system, "mode": "snapshot"}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": False, "reason": str(exc)}


def basic_flags(inventory):
    flags = []
    if not inventory.get("available"):
        return flags
    process_text = "\n".join(inventory.get("sample", [])).lower()
    for marker in ("xmrig", "mimikatz", "keylogger"):
        if marker in process_text:
            flags.append({"rule": "process-name-indicator", "indicator": marker,
                          "severity": "high", "explanation":
                          "A process name matched a basic local indicator; verify its path and publisher."})
    return flags


def watch(interval=5.0, duration=0, callback=None, stop_event=None, max_cycles=None):
    """Poll read-only process inventory. duration=0 runs until stopped.

    max_cycles is intended for deterministic tests. The callback receives each
    observation; no process is stopped, modified, or automatically quarantined.
    """
    if not isinstance(interval, (int, float)) or isinstance(interval, bool) or not 0.5 <= interval <= 3600:
        raise ValueError("interval must be between 0.5 and 3600 seconds")
    if not isinstance(duration, (int, float)) or isinstance(duration, bool) or duration < 0:
        raise ValueError("duration must be zero (until stopped) or a positive number")
    if max_cycles is not None and (not isinstance(max_cycles, int) or max_cycles < 1):
        raise ValueError("max_cycles must be a positive integer")
    stop_event = stop_event or Event()
    started = time.monotonic()
    observations = 0
    previous = None
    while not stop_event.is_set():
        if duration and time.monotonic() - started >= duration:
            break
        current = process_inventory()
        current["flags"] = basic_flags(current)
        current["observed_at"] = time.time()
        if current.get("available"):
            current["change_detected"] = previous is not None and current.get("sample") != previous
            previous = current.get("sample")
        else:
            current["change_detected"] = False
        observations += 1
        if callback:
            callback(current)
        if max_cycles is not None and observations >= max_cycles:
            break
        wait_for = interval
        if duration:
            wait_for = min(wait_for, max(0, duration - (time.monotonic() - started)))
        if wait_for <= 0:
            break
        stop_event.wait(wait_for)
    return {"observations": observations, "elapsed_seconds": round(time.monotonic() - started, 3),
            "stopped": True, "mode": "read_only_polling"}
