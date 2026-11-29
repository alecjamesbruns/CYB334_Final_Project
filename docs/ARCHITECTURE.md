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
| 1000006 | Worm (self-propagating) | `local.rules` |

## Known limitations (be honest about these in the report)

- Thresholds in `local.rules` are tuned for the lab's low volumes; on a real
  network they'd need re-tuning and would false-positive on bursty legit traffic.
- The ARP-spoof inspector needs the real lab MAC addresses filled into
  `snort.lua` before it will fire.
- The dashboard scoreboard assumes the scenario in `run_scenario.py`; if you add
  techniques, update `EXPECTED` in `dashboard.py` and `SID_LABELS` in
  `parse_alerts.py`.

## Worm / self-propagating traffic (sid 1000006)

`traffic_gen/worm.py` models an infected host spreading inside the lab: it
sweeps a set of `10.0.0.0/24` addresses on a "vulnerable" service port and
replays a fixed infection marker (`LABWORM::INFECT`) to each host, in repeated
propagation waves. On the wire the signature is **one source pushing the same
payload to many distinct destinations in a short window**.

Rule `sid:1000006` keys on that marker with `content:"LABWORM::INFECT"` plus a
`detection_filter` (`track by_src, count 10, seconds 10`). The content match is
what separates a worm from the plain SYN port scan (`sid:1000004`): the scan
carries no payload, the worm carries the same payload to every host.

**False-positive risk.** The volume threshold alone could fire on any chatty
one-to-many client (backup agents, monitoring pollers, a host talking to many
peers). The marker `content` match is what keeps it specific here — in the lab
only `worm.py` emits that exact byte string, so legitimate background traffic
(`legit_traffic.py`) never trips it. On a real network you'd replace the fixed
marker with the actual worm payload/behaviour you're hunting, and the
false-positive discussion would center on how unique that signature is.
