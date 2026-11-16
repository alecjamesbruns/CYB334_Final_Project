#!/usr/bin/env python3
"""
legit_traffic.py — Background "normal" traffic for the lab.

Generates ordinary-looking HTTP requests, DNS lookups, and ICMP pings between
lab hosts so the IDS has a realistic baseline to work against. This is the
"legitimate traffic" half of the demoable comparison: Snort should NOT alert on
any of it.

Lab-only: targets must be inside the private lab range (10.0.0.0/24). The script
refuses to run against anything else.

Usage (run on a client host inside Mininet):
    python3 legit_traffic.py --server 10.0.0.200 --duration 60
"""

import argparse
import ipaddress
import random
import subprocess
import time
import urllib.request

LAB_NET = ipaddress.ip_network("10.0.0.0/24")


def assert_lab_target(ip: str):
    if ipaddress.ip_address(ip) not in LAB_NET:
        raise SystemExit(f"refusing: {ip} is outside the lab network {LAB_NET}")


def http_get(server: str):
    try:
        with urllib.request.urlopen(f"http://{server}/", timeout=2) as r:
            r.read(256)
    except Exception:
        pass  # a failed request is fine; this is just noise generation


def dns_lookup(server: str, name: str):
    # simple scapy DNS query; kept small and well under any flood threshold
    from scapy.all import IP, UDP, DNS, DNSQR, send
    pkt = IP(dst=server) / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=name))
    send(pkt, verbose=0)


def ping(server: str):
    subprocess.run(["ping", "-c", "1", "-W", "1", server],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="10.0.0.200", help="lab server IP")
    ap.add_argument("--duration", type=int, default=60, help="seconds to run")
    args = ap.parse_args()

    assert_lab_target(args.server)

    names = ["intranet.lab", "mail.lab", "files.lab", "wiki.lab"]
    end = time.time() + args.duration
    print(f"[legit] generating normal traffic to {args.server} for {args.duration}s")

    while time.time() < end:
        choice = random.random()
        if choice < 0.5:
            http_get(args.server)
        elif choice < 0.8:
            try:
                dns_lookup(args.server, random.choice(names))
            except Exception:
                pass
        else:
            ping(args.server)
        time.sleep(random.uniform(0.3, 1.2))  # human-paced, nothing flood-like

    print("[legit] done")


if __name__ == "__main__":
    main()
