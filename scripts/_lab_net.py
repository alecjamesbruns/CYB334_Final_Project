#!/usr/bin/env python3
"""
_lab_net.py — internal helper for lab_up.sh.

Builds the lab network by reusing topology/small_net.py, optionally auto-runs
the attack scenario (so the dashboard fills on its own), then opens the Mininet
CLI. Run it via lab_up.sh, not directly.

    sudo python3 scripts/_lab_net.py            # build net, manual attacks
    sudo python3 scripts/_lab_net.py --attack   # build net, auto-fire scenario
"""
import importlib.util
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)

# Load topology/small_net.py by path (no package __init__ needed).
_spec = importlib.util.spec_from_file_location(
    "small_net", os.path.join(PROJ, "topology", "small_net.py"))
small_net = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(small_net)

from mininet.cli import CLI
from mininet.log import setLogLevel, info

MIN_WAIT = 13       # never fire before the dashboard has had time to start
SNORT_WAIT = 120    # give up waiting for Snort after this many seconds
IFF_PROMISC = 0x100


def sniffer_attached(iface):
    """True once something is capturing on `iface`.

    Snort puts its interface into promiscuous mode when it opens it for
    capture, which happens after its rules are loaded, so this means "Snort is
    ready", however Snort is installed or named.
    """
    try:
        with open("/sys/class/net/%s/flags" % iface) as f:
            return bool(int(f.read(), 16) & IFF_PROMISC)
    except (OSError, ValueError):
        return False


def wait_for_snort(iface=small_net.SNORT_IFACE):
    """Block until Snort is capturing on `iface` (or SNORT_WAIT passes)."""
    start = time.time()
    time.sleep(MIN_WAIT)
    while not sniffer_attached(iface):
        if time.time() - start > SNORT_WAIT:
            info("!!! Nothing is capturing on %s yet; firing anyway (alerts may be missed)\n"
                 % iface)
            return
        time.sleep(1)
    info("*** Snort is capturing on %s (after %ds)\n" % (iface, time.time() - start))


def main():
    setLogLevel("info")
    net, hosts = small_net.build_net()
    net.start()
    small_net.add_ids_mirror(net)   # creates s1-mon, the interface Snort listens on
    small_net.label_roles(hosts)
    small_net.start_services(hosts)

    if "--attack" in sys.argv:
        info("*** Autorun: waiting for Snort + dashboard to come up...\n")
        wait_for_snort()
        scen = os.path.join(PROJ, "traffic_gen", "run_scenario.py")
        info("*** Firing attack scenario from h_attacker\n")
        print(hosts["h_attacker"].cmd(
            "python3 %s --target 10.0.0.200 --victim 10.0.0.11 --gateway 10.0.0.1" % scen))

    info("\n*** Lab ready. Mininet CLI below (type 'exit' to tear down).\n")
    CLI(net)
    net.stop()


if __name__ == "__main__":
    main()