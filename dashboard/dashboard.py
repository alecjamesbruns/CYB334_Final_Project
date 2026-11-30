#!/usr/bin/env python3
"""
dashboard.py — Simple web dashboard for the lab IDS.

Reads alerts.db (populated by parse_alerts.py) and serves a single page showing:
  - a scripted-vs-detected scoreboard (the demoable comparison the rubric wants)
  - the raw alert feed

Pure standard-library (http.server) so there's nothing to pip-install on the VM.

Usage:
    python3 dashboard.py            # serves on http://127.0.0.1:8080
    python3 dashboard.py --port 9000
"""

import argparse
import html
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

DB = Path(__file__).resolve().parent / "alerts.db"

# The techniques run_scenario.py fires. The scoreboard compares this expected
# set against what Snort actually logged -> detection rate for the demo.
EXPECTED = ["Port scan", "SYN flood", "UDP flood", "ICMP flood", "ARP spoof", "Worm"]


def fetch_summary():
    if not DB.exists():
        return {}, []
    conn = sqlite3.connect(DB)
    counts = dict(conn.execute(
        "SELECT technique, COUNT(*) FROM alerts GROUP BY technique").fetchall())
    recent = conn.execute(
        "SELECT ts, technique, src, dst, dport, proto FROM alerts "
        "ORDER BY id DESC LIMIT 100").fetchall()
    conn.close()
    return counts, recent


def render():
    counts, recent = fetch_summary()
    detected = sum(1 for t in EXPECTED if counts.get(t, 0) > 0)
    rate = int(100 * detected / len(EXPECTED)) if EXPECTED else 0

    rows = "".join(
        f"<tr><td>{'✅' if counts.get(t,0) else '❌'}</td><td>{t}</td>"
        f"<td>{counts.get(t,0)}</td></tr>" for t in EXPECTED)

    def cell(value):
        return html.escape(str(value)) if value not in (None, "") else "—"

    def dest(dst, dport):
        return cell(dst) + (f":{dport}" if dport not in (None, "") else "")

    feed = "".join(
        f"<tr><td>{cell(ts)}</td><td>{cell(tech)}</td><td>{cell(src)}</td>"
        f"<td>{dest(dst, dport)}</td><td>{cell(proto)}</td></tr>"
        for (ts, tech, src, dst, dport, proto) in recent)

    return f"""<!doctype html><html><head><meta charset="utf-8">
<meta http-equiv="refresh" content="3">
<title>CYB334 Lab IDS Dashboard</title>
<style>
 body{{font-family:system-ui,Arial,sans-serif;margin:2rem;background:#0f1419;color:#e6edf3}}
 h1{{font-size:1.4rem}} table{{border-collapse:collapse;margin:1rem 0;width:100%}}
 th,td{{border:1px solid #30363d;padding:.4rem .6rem;text-align:left;font-size:.9rem}}
 th{{background:#161b22}} .rate{{font-size:2rem;font-weight:700}}
 .ok{{color:#3fb950}} .bad{{color:#f85149}}
</style></head><body>
<h1>CYB334 — Lab Network IDS</h1>
<p>Detection rate this run:
   <span class="rate {'ok' if rate==100 else 'bad'}">{rate}%</span>
   &nbsp;({detected}/{len(EXPECTED)} techniques caught)</p>
<h2>Scripted vs. detected</h2>
<table><tr><th></th><th>Technique (scripted)</th><th>Snort alerts</th></tr>{rows}</table>
<h2>Recent alerts</h2>
<table><tr><th>Time</th><th>Technique</th><th>Source</th><th>Dest</th><th>Proto</th></tr>{feed}</table>
<p style="color:#8b949e">Auto-refreshes every 3s. Data from alerts.db.</p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = render().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass  # quiet


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    srv = HTTPServer(("127.0.0.1", args.port), Handler)
    print(f"[dashboard] http://127.0.0.1:{args.port}  (Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
