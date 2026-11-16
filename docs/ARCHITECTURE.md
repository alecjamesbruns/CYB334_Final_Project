# Architecture

## Data flow

```
 ┌─────────────┐   legit + attack    ┌──────────┐
 │ h_attacker  │────── traffic ─────▶│   s1     │
 │ h_client1/2 │                     │ (switch) │
 └─────────────┘                     └────┬─────┘
                                          │ mirrored / sniffed
                                          ▼
                                    ┌──────────┐
                                    │ Snort 3  │  snort.lua + local.rules
                                    └────┬─────┘
                                         │ alert_json.txt
                                         ▼
                                  ┌──────────────┐
                                  │ parse_alerts │ ──▶ alerts.db (SQLite)
                                  └──────────────┘            │
                                                              ▼
                                                      ┌──────────────┐
                                                      │  dashboard   │ http://127.0.0.1:8080
                                                      └──────────────┘
```

## Components

| Layer | Tool | File | Responsibility |
|-------|------|------|----------------|
| Topology | Mininet | `topology/small_net.py` | Isolated small-business network, all RFC1918 |
| Traffic (normal) | Scapy / urllib | `traffic_gen/legit_traffic.py` | Baseline traffic Snort should ignore |
| Traffic (attacks) | Scapy | `traffic_gen/attacks.py` | SYN/UDP/ICMP flood, port scan, ARP spoof |
| Orchestration | Python | `traffic_gen/run_scenario.py` | One timed demo run |
| Detection | Snort 3 | `snort/snort.lua`, `snort/local.rules` | Custom rules, SIDs 1000001–1000005 |
| Storage | SQLite | `dashboard/parse_alerts.py` | Alert ingestion, idempotent |
| Presentation | http.server | `dashboard/dashboard.py` | Live scoreboard + alert feed |

## Isolation model

- Single VM, **Host-Only** networking — no bridged/NAT adapter.
- Mininet hosts live in network namespaces inside that VM; `s1` is not attached
  to any physical NIC.
- Both traffic generators hard-fail on any target outside `10.0.0.0/24`.
- Code is moved in/out of the VM via the read-only synced folder (see Alec's
  tutorial in the Drive), so the VM never needs internet access for git.

## SID → technique map

| SID | Technique | Rule location |
|-----|-----------|---------------|
| 1000001 | SYN flood | `local.rules` |
| 1000002 | UDP flood | `local.rules` |
| 1000003 | ICMP flood | `local.rules` |
| 1000004 | Port scan | `local.rules` |
| 1000005 | ARP spoof | `snort.lua` arp_spoof inspector |

## Known limitations (be honest about these in the report)

- Thresholds in `local.rules` are tuned for the lab's low volumes; on a real
  network they'd need re-tuning and would false-positive on bursty legit traffic.
- The ARP-spoof inspector needs the real lab MAC addresses filled into
  `snort.lua` before it will fire.
- The dashboard scoreboard assumes the scenario in `run_scenario.py`; if you add
  techniques, update `EXPECTED` in `dashboard.py` and `SID_LABELS` in
  `parse_alerts.py`.
