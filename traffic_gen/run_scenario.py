#!/usr/bin/env python3
"""
run_scenario.py — Orchestrates one full demo run for the Wednesday pipeline.

Timeline (default):
    0s   start legitimate background traffic (separate process)
    5s   port scan
    15s  SYN flood
    25s  UDP flood
    35s  ICMP flood
    45s  ARP spoof
    55s  worm (self-propagating infection marker)
    70s  stop

This is what we run live during the midpoint check-in: one command produces a
mix of normal + attack traffic, Snort logs alerts, and the dashboard shows which
techniques were caught. Each attack is labelled on stdout so the demo narration
lines up with the dashboard.

Run on the attacker host inside Mininet:
    python3 run_scenario.py --target 10.0.0.200 --victim 10.0.0.11 --gateway 10.0.0.1
"""

import argparse
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run_attack(technique, **kw):
    cmd = [sys.executable, str(HERE / "attacks.py"), technique]
    for k, v in kw.items():
        cmd += [f"--{k}", str(v)]
    print(f"\n=== {technique} === ({time.strftime('%H:%M:%S')})")
    subprocess.run(cmd)


def run_worm(**kw):
    """worm.py is its own script (not a subcommand of attacks.py), so it gets
    its own small runner."""
    cmd = [sys.executable, str(HERE / "worm.py")]
    for k, v in kw.items():
        cmd += [f"--{k}", str(v)]
    print(f"\n=== worm === ({time.strftime('%H:%M:%S')})")
    subprocess.run(cmd)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="10.0.0.200")
    ap.add_argument("--victim", default="10.0.0.11")
    ap.add_argument("--gateway", default="10.0.0.1")
    ap.add_argument("--no-legit", action="store_true",
                    help="skip the legitimate background traffic")
    args = ap.parse_args()

    legit = None
    if not args.no_legit:
        legit = subprocess.Popen(
            [sys.executable, str(HERE / "legit_traffic.py"),
             "--server", args.target, "--duration", "60"])
        print("[scenario] legitimate background traffic started")

    time.sleep(5)
    run_attack("port_scan", target=args.target)
    time.sleep(10)
    run_attack("syn_flood", target=args.target, count=300)
    time.sleep(10)
    run_attack("udp_flood", target=args.target, count=300)
    time.sleep(10)
    run_attack("icmp_flood", target=args.target, count=300)
    time.sleep(10)
    run_attack("arp_spoof", target=args.victim, gateway=args.gateway, count=20)
    time.sleep(10)
    run_worm(seed=args.target)

    if legit:
        legit.wait()
    print("\n[scenario] complete — check the dashboard for detections")


if __name__ == "__main__":
    main()
