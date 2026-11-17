# CYB334 Final Project — Non-Agentic Network Security Pipeline (Track B)

A self-contained **generate → detect → report** IDS pipeline, tested entirely
inside an isolated Mininet/VM lab with no connection to the internet or any real
host.

- **Traffic generator** (Python + Scapy) produces legitimate traffic plus a
  defined set of attack techniques.
- **Snort 3** with a custom rule set detects those techniques.
- **Dashboard** parses Snort's alerts into SQLite and shows a live
  scripted-vs-detected scoreboard.

This is the **midpoint pipeline**: network → attacker runs attacks → Snort
detects → dashboard. The more complex techniques (worms, protocol attacks, web
app attacks, MITM) come after, on the per-member branches.

> ⚠️ **Lab-only.** All traffic stays inside `10.0.0.0/24` on an isolated VM
> (Host-Only networking). The generators refuse any target outside that range.
> No scanning or attacking of real, third-party, or campus systems — per the
> assignment and the law.

## Repo layout

```
topology/     small_net.py       Mininet small-business topology
traffic_gen/  legit_traffic.py   normal background traffic (Snort should stay quiet)
              attacks.py         one function per attack technique (lab-scoped)
              run_scenario.py    orchestrates a full demo run
snort/        snort.lua          minimal Snort 3 config
              local.rules        custom detection rules (SIDs 1000001-1000005)
dashboard/    parse_alerts.py    Snort alert_json -> SQLite
              dashboard.py       live web dashboard (stdlib only)
docs/         ARCHITECTURE.md    architecture + diagram
              PIPELINE_WEDNESDAY.md   exactly what the midpoint demo shows
branch_plans/ one file per member — the goal + README for each branch
```

## One-time setup (inside the VM)

```bash
# 1. System packages
sudo apt-get update
sudo apt-get install -y mininet snort python3-pip
pip3 install -r requirements.txt

# 2. Confirm Snort 3 (not 2.x)
snort -V        # should report 3.x
```

## Running the Wednesday pipeline

Open three terminals inside the VM.

**Terminal 1 — start the lab network:**
```bash
cd topology
sudo python3 small_net.py          # drops into the Mininet CLI
```

**Terminal 2 — start Snort watching the lab switch:**
```bash
cd snort
mkdir -p logs
sudo snort -c snort.lua -i s1-eth1 -A alert_json -l ./logs
#   -i : the interface Snort sniffs (an s1 port; check `ifconfig` / `ip link`)
```

**Terminal 3 — ingest alerts + start the dashboard:**
```bash
cd dashboard
python3 parse_alerts.py --alerts ../snort/logs/alert_json.txt --follow &
python3 dashboard.py        # open http://127.0.0.1:8080
```

**Back in Terminal 1 (Mininet CLI) — run the scenario from the attacker host:**
```
h_attacker python3 ~/CYB334_Final_Project/traffic_gen/run_scenario.py \
    --target 10.0.0.200 --victim 10.0.0.11 --gateway 10.0.0.1
```

Watch the dashboard: each technique flips from ❌ to ✅ as Snort catches it, and
the detection-rate number climbs. That scoreboard is the demoable
before/after the rubric asks for.

## Requirements

See `requirements.txt`. The dashboard itself is standard-library only; Scapy is
the one real dependency for the traffic generators.

> **Running in the VM?** Setup gotchas (read-only share, log perms, absolute paths): see [docs/RUNNING_IN_VM.md](docs/RUNNING_IN_VM.md)

## One-command launch (inside the VM)

After copying the repo to a writable dir in the VM (`cp -r /mnt/project ~/cyb334`),
bring the whole pipeline up with a single command:

```bash
cd ~/cyb334/project
./scripts/lab_up.sh            # opens Mininet + Snort + Dashboard tabs, opens the browser
./scripts/lab_up.sh --attack   # same, and auto-fires the attack scenario ~15s in
```

It opens three terminal tabs (Mininet, Snort, Dashboard), starts every process in
order, resets the scoreboard, and opens `http://127.0.0.1:8080`. You'll enter your
sudo password in the Mininet and Snort tabs. Without `--attack`, fire the run
yourself from the Mininet tab when you're ready to demo. Tear down with `exit` in
the Mininet tab.
