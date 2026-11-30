#!/usr/bin/env bash
#
# lab_up.sh — one-command launcher for the CYB334 IDS lab (run inside the VM).
#
# Opens three terminal windows — Mininet, Snort, Dashboard — starts every
# process, and opens the dashboard in a browser. Run from a WRITABLE copy of the
# repo in your home (not the read-only /mnt share).
#
#   ./scripts/lab_up.sh            # bring the lab up; fire attacks yourself from the Mininet window
#   ./scripts/lab_up.sh --attack   # also auto-run the attack scenario after startup
#
# You'll be asked for your sudo password in the Mininet and Snort windows
# (Mininet and Snort need root; the dashboard does not).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJ="$(cd "$SCRIPT_DIR/.." && pwd)"
IFACE="s1-mon"   # mirror (SPAN) port of the LAN switch; created by topology/small_net.py
URL="http://127.0.0.1:8080"

[ -f "$PROJ/topology/small_net.py" ] || { echo "ERROR: can't find the project (topology/small_net.py missing)."; exit 1; }
command -v gnome-terminal >/dev/null || { echo "ERROR: gnome-terminal not found; this launcher targets the Ubuntu lab VM."; exit 1; }
case "$PROJ" in
  /mnt/*) echo "ERROR: this is the read-only share ($PROJ) — logs can't be written there."
          echo "Copy the repo to your home first:  cp -r /mnt/project ~/cyb334 && ~/cyb334/project/scripts/lab_up.sh"; exit 1;;
esac

ATTACK=""
[ "${1:-}" = "--attack" ] && ATTACK="--attack"

echo "Project: $PROJ"
echo "Starting lab — enter your sudo password in the Mininet and Snort windows when prompted."

mkdir -p "$PROJ/snort/logs"
rm -f "$PROJ/dashboard/alerts.db"   # fresh scoreboard each run

T1="cd \"$PROJ\"; sudo python3 scripts/_lab_net.py $ATTACK; exec bash"
# Snort listens on the mirror port s1-mon, which only exists once the topology
# has created it — so wait for it before starting Snort. The log is pre-created
# world-readable and re-chmodded on a loop because Snort runs as root while the
# dashboard parser runs as your user.
T2="sleep 6; sudo -v; echo 'Waiting for $IFACE (enter your sudo password in the Mininet window too)...'; until ip link show $IFACE >/dev/null 2>&1; do sleep 1; done; cd \"$PROJ/snort\"; sudo bash -c 'mkdir -p logs; rm -f logs/alert_json.txt; touch logs/alert_json.txt; chmod -R a+rX logs; ( for i in \$(seq 40); do sleep 3; chmod -R a+rX logs; done ) & exec snort -c snort.lua -i $IFACE -A alert_json -l ./logs'; exec bash"
T3="sleep 12; cd \"$PROJ\"; python3 dashboard/parse_alerts.py --alerts snort/logs/alert_json.txt --follow & sleep 1; python3 dashboard/dashboard.py; exec bash"

# Separate windows — reliable across gnome-terminal versions (multi --tab in one
# call is broken on modern Ubuntu and only runs the first command).
gnome-terminal --title="1-Mininet"   -- bash -c "$T1" || true
sleep 1
gnome-terminal --title="2-Snort"     -- bash -c "$T2" || true
sleep 1
gnome-terminal --title="3-Dashboard" -- bash -c "$T3" || true

( sleep 16; xdg-open "$URL" >/dev/null 2>&1 || true ) &

echo "Three windows opening (Mininet / Snort / Dashboard). Dashboard: $URL"
if [ -n "$ATTACK" ]; then
  echo "Attack scenario auto-fires once Snort is up — watch the dashboard fill in."
else
  echo "To fire attacks: in the Mininet window run:"
  echo "  h_attacker python3 $PROJ/traffic_gen/run_scenario.py --target 10.0.0.200 --victim 10.0.0.11 --gateway 10.0.0.1"
fi
