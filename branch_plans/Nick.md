# Branch: `Nick` — Worm / self-propagating traffic + detection

**Owner:** Nick
**Depends on:** `main` pipeline (topology + Snort + dashboard) being up.

## Goal

Add a **self-propagating ("worm") traffic pattern** to the generator and a Snort
rule that detects it. This is the "infected traffic (worms)" piece from the
proposal. Keep it a *traffic signature* — a host scanning for a service and then
replaying the same payload to each new host it finds — not real malware. All
lab-scoped (`10.0.0.0/24`), same hard guard as `attacks.py`.

## Scope this week (toward Wednesday)

Nothing required for the midpoint — the midpoint runs on `main`. Use the week to
scaffold your branch so you're ready to build right after.

## Scope after Wednesday

1. `traffic_gen/worm.py` — a function that, from an infected host:
   - scans a small set of lab IPs for an open "vulnerable" port,
   - to each host that answers, sends a fixed marker payload (the "infection"),
   - optionally has that host repeat the pattern (simulated propagation).
   Volume-capped and lab-guarded exactly like `attacks.py`.
2. `snort/local.rules` — add a rule (next free SID, `1000006`) that flags the
   repeated marker payload crossing multiple destinations from one source
   (`content:` match on the marker + `detection_filter` on distinct dsts).
3. Wire it in: add a `worm` step to `run_scenario.py`, add `"Worm"` to
   `EXPECTED` in `dashboard.py` and `SID_LABELS` in `parse_alerts.py`.

## Done criteria

- `worm.py` runs from `h_attacker`, refuses non-lab targets.
- Snort logs the new SID during a run; dashboard shows **Worm ✅**.
- A short note in `docs/ARCHITECTURE.md` on the signature and its false-positive
  risk.
