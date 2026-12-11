import json
from html import escape
from pathlib import Path
from datetime import datetime, timezone
from koral.core.analyzer import analyze_events

def build_report():
    return {"generated_at": datetime.now(timezone.utc).isoformat(),
            "product": "KORAL", "developer": "Muhammed Koç", "version": "1.0.0b4", "analysis": analyze_events()}

def export_json(path):
    data = build_report()
    Path(path).expanduser().write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return data

def export_html(path):
    data = build_report()
    a = data["analysis"]
    html = f"""<!doctype html><html><head><meta charset="utf-8"><title>KORAL Report</title>
<style>body{{font:16px system-ui;max-width:900px;margin:40px auto;padding:0 20px;background:#101820;color:#e8f0f5}}
.card{{background:#1b2a35;padding:18px;border-radius:12px;margin:12px 0}}pre{{white-space:pre-wrap}}</style></head>
<body><h1>KORAL Security Report</h1><p>Developed by Muhammed Koç</p><div class="card"><h2>Risk: {a['risk_level']} ({a['risk_score']}/100)</h2>
<p>Events analyzed: {a['event_count']}</p></div><div class="card"><h2>Severity counts</h2>
<pre>{escape(json.dumps(a['severity_counts'], indent=2))}</pre></div></body></html>"""
    Path(path).expanduser().write_text(html, encoding="utf-8")
    return data
