#!/usr/bin/env python3
"""
parse_alerts.py — Ingest Snort 3 alerts into SQLite for the dashboard.

Snort writes alert_json.txt (one JSON object per line) when the alert_json
output is enabled in snort.lua. This tails/reads that file and stores each alert
row in alerts.db. Safe to run repeatedly — it tracks the byte offset it last
read so re-runs only add new alerts.

Usage:
    python3 parse_alerts.py --alerts /path/to/logs/alert_json.txt
    python3 parse_alerts.py --alerts ... --follow     # keep tailing
"""

import argparse
import json
import sqlite3
import time
from pathlib import Path

DB = Path(__file__).resolve().parent / "alerts.db"

# (GID, SID) -> friendly technique name. GID 1 is ../snort/local.rules; GID 112
# is Snort's built-in arp_spoof inspector (enabled in ../snort/snort.lua).
# Keyed on both numbers because built-in rules reuse small SIDs (112:4 vs 1:4).
RULE_LABELS = {
    (1, 1000001): "SYN flood",
    (1, 1000002): "UDP flood",
    (1, 1000003): "ICMP flood",
    (1, 1000004): "Port scan",
    (1, 1000006): "Worm",
    (112, 2): "ARP spoof",   # ethernet/ARP mismatch (source)
    (112, 3): "ARP spoof",   # ethernet/ARP mismatch (destination)
    (112, 4): "ARP spoof",   # attempted ARP cache overwrite
}


def init_db(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            ts        TEXT,
            gid       INTEGER,
            sid       INTEGER,
            technique TEXT,
            src       TEXT,
            dst       TEXT,
            dport     INTEGER,
            proto     TEXT,
            msg       TEXT
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ingest_state (
            path   TEXT PRIMARY KEY,
            offset INTEGER
        )""")
    # alerts.db files from before the gid column existed: add it in place.
    cols = {row[1] for row in conn.execute("PRAGMA table_info(alerts)")}
    if "gid" not in cols:
        conn.execute("ALTER TABLE alerts ADD COLUMN gid INTEGER")
    conn.commit()


def get_offset(conn, path):
    row = conn.execute("SELECT offset FROM ingest_state WHERE path=?", (path,)).fetchone()
    return row[0] if row else 0


def set_offset(conn, path, offset):
    conn.execute("INSERT INTO ingest_state(path, offset) VALUES(?,?) "
                 "ON CONFLICT(path) DO UPDATE SET offset=excluded.offset",
                 (path, offset))
    conn.commit()


def ingest_once(conn, path):
    p = Path(path)
    if not p.exists():
        return 0
    start = get_offset(conn, str(p))
    added = 0
    try:
        f = p.open("r")
    except PermissionError:
        # Snort runs as root and may create the file unreadable; lab_up.sh
        # chmods it shortly after. Skip this pass instead of crashing.
        return 0
    with f:
        f.seek(start)
        while True:
            pos = f.tell()
            line = f.readline()
            if not line:
                break
            if not line.endswith("\n"):
                # Snort is mid-write: leave this line for the next pass instead
                # of skipping it (which would silently drop an alert).
                f.seek(pos)
                break
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            gid = int(obj.get("gid", 1) or 1)   # logs without a gid field: local rules
            sid = int(obj.get("sid", 0) or 0)
            # Any other arp_spoof inspector event (gid 112) still counts as ARP spoof.
            technique = RULE_LABELS.get(
                (gid, sid), "ARP spoof" if gid == 112 else obj.get("msg", "unknown"))
            conn.execute(
                "INSERT INTO alerts(ts, gid, sid, technique, src, dst, dport, proto, msg) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (obj.get("timestamp"), gid, sid,
                 technique,
                 # ARP alerts have no IP addresses; fall back to the MACs.
                 obj.get("src_addr") or obj.get("eth_src"),
                 obj.get("dst_addr") or obj.get("eth_dst"),
                 obj.get("dst_port"), obj.get("proto"), obj.get("msg")))
            added += 1
        set_offset(conn, str(p), f.tell())
    conn.commit()
    return added


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True, help="path to Snort alert_json.txt")
    ap.add_argument("--follow", action="store_true", help="keep tailing the file")
    args = ap.parse_args()

    conn = sqlite3.connect(DB)
    init_db(conn)

    n = ingest_once(conn, args.alerts)
    print(f"[parse] ingested {n} new alerts into {DB.name}")

    if args.follow:
        print("[parse] following (Ctrl-C to stop)...")
        try:
            while True:
                time.sleep(2)
                n = ingest_once(conn, args.alerts)
                if n:
                    print(f"[parse] +{n} alerts")
        except KeyboardInterrupt:
            pass

    conn.close()


if __name__ == "__main__":
    main()
