# Running the pipeline inside the isolated VM

The VM reads this repo through a **read-only** shared folder (e.g. `/mnt/project`),
which keeps it isolated from the internet. Because the share is read-only, run
from a writable copy and watch a couple of root-vs-user permission points.

## 1. Copy to a writable working dir
The read-only share can't hold Snort's logs or the dashboard DB, so copy it out:

    cp -r /mnt/project ~/cyb334 && cd ~/cyb334
    # if your user isn't in the vboxsf group, the share is only readable with sudo:
    #   sudo cp -r /mnt/project ~/cyb334 && sudo chown -R $USER:$USER ~/cyb334
    # (or add yourself once: sudo usermod -aG vboxsf $USER, then reboot)

## 2. Snort runs as root — fix log perms for the parser
Snort is launched with sudo, so its alert log is root-owned and the dashboard
parser (run as your user) can't read it. Right after starting Snort:

    sudo chmod -R a+rX snort/logs

## 3. Mininet runs commands as root — use absolute paths
At the `mininet>` prompt, `~` expands to root's home, not yours. Use a full path:

    h_attacker python3 /home/<you>/cyb334/project/traffic_gen/run_scenario.py \
        --target 10.0.0.200 --victim 10.0.0.11 --gateway 10.0.0.1

## Which interface Snort sniffs
All attacks originate from `h_attacker`, whose switch link is `s1-eth3` (it's the
3rd host wired in small_net.py). Point Snort there:

    sudo snort -c snort.lua -i s1-eth3 -A alert_json -l ./logs

## Known follow-up
The `arp_spoof` inspector in snort.lua uses placeholder MACs, so ARP-spoof
detection won't fire until the real lab MACs are filled in (see Ian's branch).
The other four techniques (SYN/UDP/ICMP flood, port scan) detect out of the box.
