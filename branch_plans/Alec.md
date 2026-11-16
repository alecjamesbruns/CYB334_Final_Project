# Branch: `Alec` — Topology hardening + Snort tuning / detection analysis

**Owner:** Alec
**Depends on:** `main` pipeline being up (you built the base `small_net.py`).

## Goal

Make the lab topology match a small business more realistically and own the
**before/after detection analysis** the rubric explicitly wants ("which
techniques were detected, which were missed, and how rules were tuned to close
gaps").

## Scope this week (toward Wednesday)

- Confirm `small_net.py` runs cleanly on a fresh VM and the Snort interface name
  is documented (the `-i` value differs per machine).
- Fill real lab MACs into `snort/snort.lua` arp_spoof section and verify the ARP
  rule actually fires.

## Scope after Wednesday

1. Extend `topology/small_net.py`: add a separate DNS host, a second switch, and
   a basic gateway routing config so the network looks less flat.
2. `docs/DETECTION_ANALYSIS.md` — for each technique: scripted count vs detected
   count, false positives against `legit_traffic.py`, and what threshold you
   changed to fix gaps. This is the core of the report's results section.
3. Tune `local.rules` thresholds and record the reasoning.

## Done criteria

- Topology still passes `sudo python3 small_net.py --test` (pingall 0% dropped).
- `DETECTION_ANALYSIS.md` has a filled-in table with real numbers from a run.
- At least one documented rule tuning (a threshold you changed and why).
