"""Transparent severity-weighted event analysis (deterministic, not ML)."""
from .db import recent_events
from .config import load_config
from datetime import datetime, timezone

WEIGHTS = {"info": 5, "low": 15, "medium": 35, "high": 60, "critical": 85}

def correlate_events(events, window_seconds=300):
    """Group temporally adjacent events by source using deterministic rules."""
    if not isinstance(window_seconds, int) or not 1 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be between 1 and 86400")
    parsed = []
    for event in events:
        try:
            stamp = datetime.fromisoformat(event["created_at"].replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            parsed.append((stamp.timestamp(), event))
        except (KeyError, TypeError, ValueError):
            continue
    parsed.sort(key=lambda item: item[0])
    clusters = []
    for timestamp, event in parsed:
        if clusters and clusters[-1]["source"] == event["source"] and timestamp - clusters[-1]["last_timestamp"] <= window_seconds:
            cluster = clusters[-1]
            cluster["event_ids"].append(event["id"])
            cluster["event_types"].append(event["event_type"])
            cluster["last_timestamp"] = timestamp
        else:
            clusters.append({"source": event["source"], "event_ids": [event["id"]],
                             "event_types": [event["event_type"]], "first_timestamp": timestamp,
                             "last_timestamp": timestamp})
    output = []
    for cluster in clusters:
        if len(cluster["event_ids"]) >= 2:
            output.append({"source": cluster["source"], "event_ids": cluster["event_ids"],
                           "event_types": cluster["event_types"],
                           "event_count": len(cluster["event_ids"]),
                           "window_seconds": window_seconds,
                           "rule": "same_source_temporal_proximity"})
    return output


def analyze_events(limit=100):
    events = recent_events(limit)
    score = min(100, sum(WEIGHTS.get(e["severity"].lower(), 10) for e in events[:20]))
    counts = {}
    for event in events:
        counts[event["severity"]] = counts.get(event["severity"], 0) + 1
    thresholds = load_config()["risk_thresholds"]
    level = ("critical" if score >= 85 else "high" if score >= thresholds["high"]
             else "medium" if score >= thresholds["medium"]
             else "low" if score >= thresholds["low"] else "info")
    return {"risk_score": score, "risk_level": level, "event_count": len(events),
            "severity_counts": counts, "events": events,
            "correlations": correlate_events(events),
            "correlation_method": "same_source_temporal_proximity",
            "method": "deterministic_severity_weighting", "model_used": False}
