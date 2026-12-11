from http.server import BaseHTTPRequestHandler, HTTPServer
from html import escape
import json
from koral.core.db import recent_events
from koral.core.analyzer import analyze_events

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/status":
            body = json.dumps(analyze_events()).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            return
        events = recent_events(40)
        rows = "".join(
            f"<tr><td>{escape(str(e['created_at']))}</td><td>{escape(e['severity'])}</td>"
            f"<td>{escape(e['event_type'])}</td><td>{escape(e['message'])}</td></tr>"
            for e in events
        )
        a = analyze_events()
        page = f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>KORAL Dashboard</title><style>
body{{font:15px system-ui;background:#0b1220;color:#e5edf7;margin:0;padding:24px}}
main{{max-width:1100px;margin:auto}}.card{{background:#172337;padding:20px;border-radius:14px;margin:12px 0}}
table{{width:100%;border-collapse:collapse}}td,th{{padding:10px;border-bottom:1px solid #34445b;text-align:left}}
small{{color:#9fb1c8}}</style></head><body><main><h1>KORAL <small>Security Dashboard</small></h1><p><small>Developed by Muhammed Koç · Defensive Security Ecosystem</small></p>
<div class="card"><h2>Risk score: {a['risk_score']}/100 · {escape(a['risk_level'])}</h2>
<p>Events analyzed: {a['event_count']}</p></div><div class="card"><h2>Recent events</h2>
<table><tr><th>Time</th><th>Severity</th><th>Type</th><th>Message</th></tr>{rows}</table></div>
<p><small>Local dashboard · Read-only · API: /api/status</small></p></main></body></html>""".encode()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page))); self.end_headers(); self.wfile.write(page)

    def log_message(self, fmt, *args):
        pass

def serve(host="127.0.0.1", port=8765):
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Dashboard binds to loopback only in this release")
    server = HTTPServer((host, int(port)), Handler)
    print(f"KORAL dashboard: http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
