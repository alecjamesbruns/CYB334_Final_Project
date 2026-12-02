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
> No scanning or attacking of real, third-party, or campus systems.
> If needed, turn networking on just long enough to clone the repo from git, then
> switch the VM back to Host-Only. Otherwise, create a shared folder between the VM
> and your local machine (with Read+Write permissions).

## Repo layout

```
topology/     small_net.py       Mininet small-business topology
traffic_gen/  legit_traffic.py   normal background traffic (Snort should stay quiet)
              attacks.py         one function per attack technique (lab-scoped)
              worm.py            lab-scoped worm propagation simulation
              run_scenario.py    orchestrates a full demo run
snort/        snort.lua          minimal Snort 3 config
              local.rules        custom detection rules (SIDs 1000001-1000006)
dashboard/    parse_alerts.py    Snort alert_json -> SQLite
              dashboard.py       live web dashboard (stdlib only)
scripts/      lab_up.sh          one-command launcher (Mininet + Snort + Dashboard)
docs/         ARCHITECTURE.md    architecture + diagram
              PIPELINE_WEDNESDAY.md   exactly what the midpoint demo shows
branch_plans/ one file per member — the goal + README for each branch
```

## One-time setup (inside the VM)

```bash
# 1. System packages
sudo apt-get update
sudo apt-get install -y mininet python3-pip
sudo apt install -y gnome-terminal
sudo apt install -y python3-scapy   # use apt, not pip: the generators run as root,
                                    # and root's python3 can't see a pip/venv install

# 2. Confirm Snort 3 (not 2.x)
snort -V        # should report 3.x
```

### 2.5 Snort installation (if needed)

Ubuntu's apt doesn't have a usable `snort` package (on a fresh VM `apt install snort` isn't found), so build Snort 3 from source.

**Install dependencies**
```bash
sudo apt update
sudo apt install -y build-essential cmake git autoconf automake libtool pkg-config \
  flex bison libpcap-dev libdumbnet-dev libhwloc-dev libluajit-5.1-dev \
  libssl-dev libpcre2-dev zlib1g-dev liblzma-dev
```

**Build and install LibDAQ**
```bash
mkdir -p "$HOME/snort-build"
cd "$HOME/snort-build"
git clone https://github.com/snort3/libdaq.git
cd libdaq
./bootstrap
./configure --prefix=/usr/local
make -j2
sudo make install
sudo ldconfig
git rev-parse HEAD
```

**Build and install Snort 3**
```bash
cd "$HOME/snort-build"
git clone https://github.com/snort3/snort3.git
cd snort3
rm -rf build
./configure_cmake.sh --prefix=/usr/local
cmake --build build -j2
sudo cmake --install build
sudo ldconfig
git rev-parse HEAD
```

**Verify Snort**
```bash
/usr/local/bin/snort -V
/usr/local/bin/snort --daq-list
```

## One-command launch (inside the VM)

After copying the repo to a writable dir in the VM (`cp -r /mnt/project ~/cyb334`),
bring the whole pipeline up with a single command:

```bash
cd ~/cyb334/project
./scripts/lab_up.sh --attack   # opens Mininet + Snort + Dashboard windows, opens the browser, and auto-fires the attack scenario ~15s in

./scripts/lab_up.sh            # opens the same tools, but does not auto-fire the attack; run it yourself from the Mininet window
```

If you cloned the repo with git instead of copying it from the shared folder, run
the same script from the clone: `cd CYB334_Final_Project && ./scripts/lab_up.sh --attack`.

It opens three terminal windows (Mininet, Snort, Dashboard), starts every process in
order, resets the scoreboard, and opens `http://127.0.0.1:8080`. You'll enter your
sudo password in the Mininet and Snort windows. Without `--attack`, fire the run
yourself from the Mininet window when you're ready to demo. Tear down with `exit` in
the Mininet window.

## Requirements

The dashboard itself is standard-library only; Scapy is the one real dependency
for the traffic generators. Everything is installed with apt (or built from
source, for Snort 3) as shown in One-time setup; there's no pip step. Scapy comes
from `sudo apt install -y python3-scapy`, because the generators run as root and
root's python3 can't see a pip/venv install.

> **Running in the VM?** Setup gotchas (read-only share, log perms, absolute paths): see [docs/RUNNING_IN_VM.md](docs/RUNNING_IN_VM.md)
