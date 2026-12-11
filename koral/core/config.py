"""Validated, atomic local configuration management."""
from pathlib import Path
import json
import os
import tempfile

APP_DIR = Path(os.environ.get("KORAL_HOME", Path.home() / ".koral")).expanduser()
DB_PATH = APP_DIR / "koral.db"
CONFIG_PATH = APP_DIR / "config.json"
DEFAULT_CONFIG = {"dashboard_host": "127.0.0.1", "dashboard_port": 8765,
                  "risk_thresholds": {"low": 25, "medium": 50, "high": 75}, "language": "en"}

def validate_config(data):
    if not isinstance(data, dict):
        raise ValueError("Configuration must be a JSON object")
    merged = {**DEFAULT_CONFIG, **data}
    if merged["dashboard_host"] not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Dashboard must bind to loopback")
    port = merged["dashboard_port"]
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("dashboard_port must be between 1 and 65535")
    if merged["language"] not in ("tr", "en"):
        raise ValueError("language must be 'tr' or 'en'")
    thresholds = merged["risk_thresholds"]
    if not isinstance(thresholds, dict):
        raise ValueError("risk_thresholds must be an object")
    normalized = {}
    for key in ("low", "medium", "high"):
        value = thresholds.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 100:
            raise ValueError("risk_thresholds must define low/medium/high integers from 0 to 100")
        normalized[key] = value
    if not normalized["low"] <= normalized["medium"] <= normalized["high"]:
        raise ValueError("risk thresholds must be ordered low <= medium <= high")
    merged["risk_thresholds"] = normalized
    return merged

def ensure_home():
    APP_DIR.mkdir(parents=True, exist_ok=True)
    try: APP_DIR.chmod(0o700)
    except OSError: pass
    if not CONFIG_PATH.exists(): save_config(DEFAULT_CONFIG)
    return APP_DIR

def save_config(data):
    merged = validate_config(data)
    APP_DIR.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix="config-", suffix=".json", dir=str(APP_DIR))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(merged, handle, indent=2, ensure_ascii=False)
            handle.flush(); os.fsync(handle.fileno())
        try: os.chmod(temp_name, 0o600)
        except OSError: pass
        os.replace(temp_name, CONFIG_PATH)
    finally:
        if os.path.exists(temp_name): os.unlink(temp_name)
    return merged

def load_config():
    ensure_home()
    try:
        return validate_config(json.loads(CONFIG_PATH.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return DEFAULT_CONFIG.copy()
