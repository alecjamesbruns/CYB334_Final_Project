# Branch: `Aaron` — Web-application attacks + dashboard polish

**Owner:** Aaron
**Depends on:** `main` pipeline being up.

## Goal

Add the **web-application attack traffic** from the proposal (HTTP-based: SQLi-
style query strings, directory traversal, obvious malicious User-Agents) against
the lab web server on `h_dmz`, with Snort rules that match the payloads. Then
own the **dashboard** so the demo looks clean.

## Scope this week (toward Wednesday)

Nothing required for the midpoint, but the dashboard is shared — if you spot
anything rough in `dashboard/dashboard.py`, fixing it helps everyone's demo.

## Scope after Wednesday

1. `traffic_gen/webapp_attacks.py` — send crafted HTTP requests to
   `http://10.0.0.200/` containing textbook malicious patterns (lab server only).
2. `snort/local.rules` — `content:`/`pcre:` rules on the HTTP payloads
   (SIDs `1000010`+): e.g. `' OR 1=1`, `../../`, known bad UA strings.
3. Dashboard: add a per-source breakdown and a small time-series of alerts so the
   results section has a visual. Keep it standard-library (no new pip deps).

## Done criteria

- `webapp_attacks.py` runs, refuses non-lab targets, hits only `10.0.0.200`.
- Snort logs the HTTP rule SIDs; dashboard shows the web techniques ✅.
- Dashboard shows a per-source breakdown without new dependencies.
