# Midpoint check-in — what we show Wednesday

The rubric's midpoint milestone (due Nov 18) is: **"lab pipeline working manually,
pre-agent/pre-automation."** We don't need the advanced attacks yet — we need the
end-to-end loop running live.

## The one thing to demonstrate

> Generate a mix of legitimate and attack traffic inside the isolated lab, have
> Snort 3 detect the attacks with our custom rules, and show the detections on a
> dashboard — with a scripted-vs-detected comparison.

That is the whole Track B pipeline in miniature. Everything after Wednesday is
*adding more attack types and tuning rules*, not new architecture.

## 90-second demo script

1. **Show isolation** — `small_net.py` is up; all addresses are `10.0.0.x`, VM is
   Host-Only. "Nothing here touches the internet or campus."
2. **Show baseline** — dashboard at 0%, legit traffic flowing, Snort quiet.
3. **Run the scenario** — `run_scenario.py` fires port scan → SYN flood → UDP
   flood → ICMP flood → ARP spoof, each labelled on screen.
4. **Show detection** — dashboard flips each technique ❌→✅, detection rate hits
   100% (5/5), alert feed fills in.
5. **Point at the gap** — "These are the Homework-3-level attacks. The branches
   (worms, protocol attacks, MITM, web-app attacks) build on this same loop."

## Division of labor for the week

See `../branch_plans/`. In short:
- **Pipeline (this repo, main)** — done: get it running on everyone's VM.
- **Nick** — worm/self-propagating traffic signature + detection.
- **Alec** — topology hardening + Snort tuning / false-positive analysis.
- **Ian** — protocol attacks (ARP/DNS/ICMP-based) + rules.
- **Aaron** — web-application attack traffic + detection + dashboard polish.

## Checklist before Wednesday

- [ ] `small_net.py` runs on each member's VM (`sudo python3 small_net.py --test`)
- [ ] Snort 3 installed, `snort -V` shows 3.x
- [ ] `snort.lua` ARP MACs filled in from each VM
- [ ] Full `run_scenario.py` run reaches 100% on the dashboard at least once
- [ ] Screenshot/recording of a clean run saved for the slides
