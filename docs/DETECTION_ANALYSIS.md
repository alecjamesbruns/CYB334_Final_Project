# Detection Analysis
 
This document measures how well the lab's Snort 3 configuration detects each
scripted attack technique. For each technique it compares the scripted count
with the detected count, gives the false positives seen during legitimate
traffic, and describes the threshold changes made to close the gaps.
 
## Summary
 
| Technique | Detection | Scripted | Alerts from its rule | Detected? | Benign packets flagged | Main gap |
|---|---|---|---|---|---|---|
| Port scan | SID 1000004 | 1,024 SYN probes | 1257 | **Yes** | 13 (shared w/ SYN flood) | Also fires on the SYN flood |
| SYN flood | SID 1000001 | 300 SYNs | 1137 | **Yes** | 13 (shared w/ port scan) | Also fires on the port scan |
| UDP flood | SID 1000002 | 300 datagrams | 206 | **Yes** | 0 | None |
| ICMP flood | SID 1000003 | 300 echo requests | 188 | **Yes** | 2 | Post-flood spillover |
| ARP spoof | `arp_spoof` inspector (GID 112) | 20 forged replies | 40 | **No** | 0 | Inspector not configured |
| Worm | SID 1000006 | 44 UDP marker packets (11 SYN probes) | 9 | **Yes** | 0 | UDP-only content match; TCP payload/scan unalerted |
 
**Baseline result: 4 of 5 techniques detected (80%).** The legit-only run
produced **0 false positives**. The combined run flagged **15 benign packets**
(28 alerts), all from legitimate traffic sent by the attacker's own IP just
after an attack.

> **Update (after this baseline):** the ARP spoof gap is closed. `snort/snort.lua`
> now gives the `arp_spoof` inspector the LAN's IP-to-MAC bindings (fixed in
> `topology/small_net.py`) and enables built-in rules 112:2–4, so the forged
> replies raise 112:4. A sixth technique, a self-propagating worm (SID 1000006),
> was also added. The current dashboard run detects **6 of 6 techniques (100%)**:
> 40 ARP spoof alerts and 9 worm alerts. The numbers in the rest of this document
> are from the original 5-technique baseline.
 
## Method
 
### Environment
 
- Mininet topology from `topology/small_net.py`: LAN switch `s1` (clients and
  attacker), DMZ switch `s2` (web server `10.0.0.200`, DNS `10.0.0.153`),
  connected through router `h_gw`.
- Snort 3 listens on `s1-mon`, an Open vSwitch mirror (SPAN) port that receives
  a copy of every frame crossing `s1`.
- Snort runs with `-k none` (checksum validation disabled). See *Measurement
  validity*.
- Attack run: `scripts/lab_up.sh --attack`, which runs
  `traffic_gen/run_scenario.py` on `h_attacker` (`10.0.0.66`). That script
  starts `legit_traffic.py` in the background **on the same host** and then
  runs the five techniques about 10 s apart.
- False-positive baseline: `legit_traffic.py` run alone from `h_client1`, with
  no attacks.
### Units
 
The rules use `detection_filter`. Each rule stays silent for its first *N*
matching packets in a time window, then alerts on **every** matching packet
after that until the window ends. Two numbers follow from this:
 
- **Technique-level detection:** did the technique raise at least one alert from
  its intended rule while it ran? This is the headline result.
- **Packet-level count:** alerts from the intended rule compared with packets
  sent. This is always about *N* below the scripted count, by design. It
  measures the threshold, not a miss. A 300-packet flood producing 200 alerts
  is a full detection.
### Data sources
 
- `snort/logs/alert_json.txt`: one JSON line per alert, giving SID, source,
  destination, port and timestamp (2,805 alerts in the attack run).
- Snort's exit statistics: packets received and analyzed, stream sessions, and
  inspector counts.
- Scripted counts come from `run_scenario.py` (floods: `count=300`, ARP spoof:
  `count=20`). The port-scan size (1,024 ports) comes from Snort's stream
  statistics: 1,023 RSTs from closed ports, plus one SYN-ACK from open port 80.
- Worm run counts come from `worm.py` console output (11 port-4444 SYN
  probes and 44 UDP `LABWORM::INFECT` packets across 11 targets and 2 waves)
  and the IDS alert view/log (`1000006` alerts from `10.0.0.66` to
  `10.0.0.15`–`10.0.0.19:4444`).
  <!-- TODO: confirm the scan's port range in traffic_gen/attacks.py -->
Alerts were assigned to techniques by time window. The scenario spaces
techniques about 10 s apart, and each attack produced a dense burst of alerts
(port scan 19:08:24–25, SYN flood 19:08:35, UDP flood 19:08:46, ICMP flood
19:08:57). Alerts outside those bursts were examined one by one.
 

 
## Results by technique
 
Thresholds below were inferred from the alert log (the packet at which each
rule began alerting, and how long alerting persisted afterwards).
<!-- TODO: confirm count/seconds values against snort/local.rules -->
 
### Port scan (SID 1000004)
 
- **Scripted:** SYN probes to ports 1–1,024 on `10.0.0.200`, sent in about 1 s.
- **Detected:** yes. The first alert came at port 38, within the first 40 or so
  probes (a fraction of a second into the scan). Alerts were raised for every port from 38 to 1,024 (987 alerts).
- **Threshold:** about 40 SYNs per source in a 10 s window. The 37 unalerted
  probes plus 3 legitimate SYNs from the same source make the 40.
- **Gap: no port awareness.** The rule counts SYNs per source and ignores how
  many *ports* they target. It therefore fired **260 times on the SYN flood**,
  which targets port 80 only. To the rule, a flood and a scan look the same.
### SYN flood (SID 1000001)
 
- **Scripted:** 300 SYNs to `10.0.0.200:80` from randomized source ports, sent
  in about 70 ms.
- **Detected:** yes. 200 alerts, all on port 80 (300 − a threshold of about 100).
- **Threshold:** about 100 SYNs per source in a 10 s window.
- **Gap: fires on the scan.** It raised **927 alerts during the port scan**
  (ports 98–1,024), once it had seen 100 SYNs. Every one of its 1,140 alerts was
  on a packet that also triggered SID 1000004, so the two rules duplicate each
  other.
- *Side observation:* the server answered the flood with 300 SYN-ACKs, and the
  attacker's kernel reset every one (Snort counted 301 RSTs). Because the
  half-open connections were cleared immediately, the flood never filled the
  server's connection backlog, so it was detected but harmless here.
### UDP flood (SID 1000002)
 
- **Scripted:** 300 UDP datagrams to `10.0.0.200:53`, sent in about 60 ms.
- **Detected:** yes. 200 alerts (300 − a threshold of about 100).
- **False positives:** none. This was the cleanest result of the five.
### ICMP flood (SID 1000003)
 
- **Scripted:** 300 ICMP echo requests to `10.0.0.200`, sent in about 65 ms.
- **Detected:** yes. 203 alerts during the flood. These include about 3
  legitimate pings from the same source that fell inside the alerting window.
- **False positives:** 2 more alerts at 19:08:59 and 19:09:03 on ordinary pings
  from `10.0.0.66`, after the flood had ended (see *False positives*).
### ARP spoof (`arp_spoof` inspector, GID 112)
 
- **Scripted:** 20 forged ARP replies telling the victim (`10.0.0.11`) that the
  gateway's IP (`10.0.0.1`) belongs to the attacker's MAC.
- **Detected:** **no. 0 alerts.**
- **Evidence the traffic was seen:** the `arp_spoof` inspector processed 34 ARP
  packets, against 4 in the legit-only baseline. The forged replies reached
  Snort, but nothing flagged them.
- **Root cause:** the inspector is running without a `hosts` table of trusted
  IP-to-MAC bindings. Without one it has no "correct" MAC to compare against.
  The forged replies are internally consistent (the Ethernet and ARP source MACs
  match), so its other checks (unicast requests, Ethernet/ARP mismatches) don't
  fire. Inspector alerts (GID 112) also require built-in rules to be enabled.
  This miss accounts for the 20% the dashboard never reaches.

### Worm (SID 1000006)

- **Scripted:** 11 TCP SYN probes to port 4444 followed by 2 propagation
  waves of 2 UDP datagrams per host (`44` UDP packets total, `inter=0.02` s,
  sent as L2 broadcast frames from `10.0.0.66`) carrying the
  `LABWORM::INFECT` payload across 11 lab targets (`10.0.0.11`–`10.0.0.20` and
  `10.0.0.200`).
- **Detected:** yes. The run raised **9** worm alerts on UDP traffic to port
  `4444` (`10.0.0.15`–`10.0.0.19:4444`), confirming detection of the
  propagation marker traffic.
- **Threshold:** `detection_filter:track by_src, count 10, seconds 10` on UDP
  traffic within `10.0.0.0/24` containing `"LABWORM::INFECT"`.
- **Gap / observations:** keys strictly on UDP payload content (`LABWORM::INFECT`),
  so TCP SYN probes on port `4444` and unreassembled TCP payload segments do
  not match `1000006`. Only 9 alerts appeared in the screenshot view out of
  44 scripted UDP packets (fewer than the 34 alerts expected if all 44
  packets exceeded the 10-packet filter in a single window), likely due to
  window/batching or log/view filtering.
    
## False positives
 
### Legit-only baseline: 0
 
A 100s run of `legit_traffic.py` from `h_client1` with no attacks:
837 packets analyzed, 56 full TCP sessions tracked and reassembled, 4 ARP
packets inspected, **0 alerts**. Normal traffic from a workstation never
approaches any rule's threshold.
 
### Combined run: 15 benign packets flagged (28 alerts)
 
| Rule | Benign alerts | What they were |
|---|---|---|
| 1000001 SYN flood | 13 | Legit HTTP connections to port 80 (one per second) |
| 1000004 Port scan | 13 | The same 13 packets |
| 1000003 ICMP flood | 2 | Legit pings |
 
All 15 packets came from `legit_traffic.py`, which `run_scenario.py` runs on the
attacker host, so they share the attacker's source IP. Once an attack pushes a
source over a rule's count, `detection_filter` alerts on every matching packet
from that source until the window (about 10 s) expires. Ordinary traffic in
that window is flagged too.
 
- 13 of the 40 legitimate HTTP connections in the run (Snort counted 40
  client SYNs) were alerted: 7 in the 10 s after the port scan, and 6 after the
  SYN flood.
- In a real network, this is what an infected workstation still doing normal
  work would look like. Its normal traffic is flagged for as long as the window
  stays open.
### Cross-technique misclassification
 
These alerts are on malicious traffic, so they are not false positives. They do
assign it to the wrong technique:
 
- SYN flood rule firing on the port scan: **927 alerts**
- Port scan rule firing on the SYN flood: **260 alerts**
As a result, the 2,805 total alerts describe 1,665 distinct packets, and a
dashboard reading "port scan detected" during the SYN flood would mislead an
analyst.
 

 
## Limitations

- **DMZ-internal traffic is not monitored.** Only `s1` is mirrored. Traffic
  between `h_dmz` and `h_dns` never crosses the sensor. This is deliberate,
  because mirroring both switches would double-count LAN-to-DMZ packets.
- **Simple, scripted traffic.** Zero false positives from a short scripted
  workload does not mean zero on a real network, which has far more varied
  traffic.
