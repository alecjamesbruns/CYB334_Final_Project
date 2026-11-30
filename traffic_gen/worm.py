#!/usr/bin/env python3
"""
worm.py — Self-propagating ("worm") traffic pattern for the lab IDS (LAB ONLY).

This is the "infected traffic (worms)" technique for the CYB334 final project.
It is NOT malware: it generates a *traffic signature* that looks like a worm
spreading, so Snort 3 has something realistic to detect. From one infected host
it:

    1. scans a small set of lab IPs for an open "vulnerable" service port, then
    2. replays a fixed infection MARKER payload to each of those hosts
       (the "infection write"), and
    3. (simulated) treats each newly infected host as a new spreader — modelled
       here as a second fan-out wave from the same source, so the on-the-wire
       signature is: one source pushing the same marker to many distinct
       destinations in a short window.

That fan-out (identical payload, one source, many dsts, short window) is exactly
what rule sid:1000006 in ../snort/local.rules keys on. The content match on the
marker is what tells a worm apart from an ordinary port scan (which carries no
payload).

HARD GUARD: every target must be inside 10.0.0.0/24 (our Mininet lab). The script
exits immediately if asked to touch anything else, and total packets are capped.
Do not remove this guard — the assignment and the law both require all traffic to
stay inside the isolated lab.

Usage (run on the attacker host inside Mininet):
    python3 worm.py                                  # scan default lab set, infect
    python3 worm.py --seed 10.0.0.200 --count 3      # 3 marker writes per host
    python3 worm.py --targets 10.0.0.11,10.0.0.12    # explicit target list
"""

import argparse
import ipaddress
import time

LAB_NET = ipaddress.ip_network("10.0.0.0/24")

# The "vulnerable service" the worm spreads over, and the infection marker it
# writes to every host it reaches. The marker is the content Snort matches on.
VULN_PORT = 4444
MARKER = b"LABWORM::INFECT"

# Volume caps — detection, not disruption. Total packets sent is bounded so a
# "spreading worm" never wedges the VM.
MAX_COUNT = 1000

# Default set of lab hosts the worm sweeps when --targets isn't given: the two
# workstations, the DMZ server, and a block of would-be hosts it probes blindly
# (a real worm scans addresses whether or not anything answers).
DEFAULT_TARGETS = (
    ["10.0.0.11", "10.0.0.12", "10.0.0.200"]
    + [f"10.0.0.{n}" for n in range(13, 21)]
)


def _check(ip: str):
    if ipaddress.ip_address(ip) not in LAB_NET:
        raise SystemExit(f"refusing: {ip} is outside the lab network {LAB_NET}")


def _send_l2(pkts):
    """Send IP packets as broadcast Ethernet frames out the lab interface.

    Plain scapy send() ARPs for every destination first, and an address with no
    host behind it (most of the sweep) costs a ~2s ARP timeout per packet. That
    stretched each wave over ~30s, too slow to cross the rule's
    10-packets-in-10-seconds threshold. Broadcasting skips ARP entirely, so the
    burst goes out in about a second."""
    from scapy.all import Ether, conf, sendp
    iface = conf.route.route(pkts[0].dst)[0]
    frames = [Ether(dst="ff:ff:ff:ff:ff:ff") / p for p in pkts]
    sendp(frames, iface=iface, verbose=0, inter=0.02)


def scan(targets, port):
    """SYN-probe each target on the worm's service port (the 'find a victim'
    step). We don't wait on replies — in the lab the point is that the probe
    crosses the monitored switch; whoever answers is treated as infectable."""
    from scapy.all import IP, TCP, RandShort
    pkts = [IP(dst=t) / TCP(sport=RandShort(), dport=port, flags="S") for t in targets]
    _send_l2(pkts)
    print(f"[worm] scanned {len(targets)} hosts on port {port} for the service")


def infect(targets, port, count):
    """Replay the infection MARKER to every target `count` times — the 'write
    the payload to each new host' step. One source, identical payload, many
    distinct dsts: the worm signature.

    Sent as single UDP datagrams (like SQL Slammer). Lone TCP data segments with
    no handshake get queued by Snort 3's stream reassembly and never reach the
    content check, so a TCP version of this marker goes undetected."""
    from scapy.all import IP, UDP, Raw, RandShort
    pkts = []
    for t in targets:
        for _ in range(count):
            pkts.append(
                IP(dst=t)
                / UDP(sport=RandShort(), dport=port)
                / Raw(MARKER)
            )
    _send_l2(pkts)
    print(f"[worm] wrote infection marker to {len(targets)} hosts "
          f"x{count} ({len(pkts)} packets)")
    return len(pkts)


def main():
    ap = argparse.ArgumentParser(
        description="Self-propagating 'worm' traffic generator (lab only)")
    ap.add_argument("--seed", default="10.0.0.200",
                    help="host the infection starts from / seeds (informational)")
    ap.add_argument("--targets", default=None,
                    help="comma-separated lab IPs to sweep (default: lab set)")
    ap.add_argument("--port", type=int, default=VULN_PORT,
                    help=f"vulnerable service port (default {VULN_PORT})")
    ap.add_argument("--count", type=int, default=2,
                    help="marker writes per host, per wave (default 2)")
    ap.add_argument("--waves", type=int, default=2,
                    help="propagation waves to simulate (default 2)")
    args = ap.parse_args()

    targets = (args.targets.split(",") if args.targets else list(DEFAULT_TARGETS))
    targets = [t.strip() for t in targets if t.strip()]

    # Guard the seed and every target before a single packet goes out.
    _check(args.seed)
    for t in targets:
        _check(t)

    # Bound total volume: scan packets + (waves * targets * count) marker packets.
    projected = len(targets) + args.waves * len(targets) * args.count
    if projected > MAX_COUNT:
        raise SystemExit(
            f"refusing: projected {projected} packets exceeds lab cap {MAX_COUNT}")

    print(f"[worm] seed={args.seed} targets={len(targets)} "
          f"port={args.port} waves={args.waves} count={args.count}")

    scan(targets, args.port)
    sent = 0
    for w in range(1, args.waves + 1):
        # Each wave models the previous wave's hosts now spreading too; on the
        # wire it's the same source fanning the marker out again.
        print(f"[worm] propagation wave {w}/{args.waves}")
        sent += infect(targets, args.port, args.count)
        if w < args.waves:
            time.sleep(0.5)

    print(f"[worm] done — {sent} infection packets across {len(targets)} hosts")


if __name__ == "__main__":
    main()
