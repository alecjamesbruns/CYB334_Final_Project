# Branch: `Ian` — Protocol attacks + detection

**Owner:** Ian
**Depends on:** `main` pipeline being up.

## Goal

Add the **protocol-layer attacks** from the proposal — IP fragmentation,
DNS spoofing, and an ARP-based MITM that goes a step beyond the single forged
reply in `attacks.py` — plus Snort rules to catch them. Lab-scoped, same guard.

## Scope this week (toward Wednesday)

Nothing required for the midpoint. Scaffold the branch and pick which two
protocol attacks you'll start with (suggest: IP fragmentation + DNS spoof).

## Scope after Wednesday

1. `traffic_gen/protocol_attacks.py`:
   - `ip_fragment` — overlapping/oversized fragments to a lab host.
   - `dns_spoof` — forged DNS responses for a lab name.
   - (stretch) sustained `arp_mitm` — continuous ARP poisoning of victim↔gateway.
2. `snort/local.rules` — rules for each (SIDs `1000007`+): fragmentation anomaly,
   DNS response from an unexpected source, etc.
3. Wire each into `run_scenario.py`, `dashboard.py` `EXPECTED`, and
   `parse_alerts.py` `SID_LABELS`.

## Done criteria

- Each attack runs from `h_attacker`, refuses non-lab targets.
- Snort logs the new SIDs; dashboard shows each new technique ✅.
- Note in `docs/ARCHITECTURE.md` on each signature + false-positive risk.
