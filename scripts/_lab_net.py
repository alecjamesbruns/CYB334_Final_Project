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


def main():
    setLogLevel("info")
    net, hosts = small_net.build_net()
    net.start()
    small_net.label_roles(hosts)
    small_net.start_services(hosts)

    if "--attack" in sys.argv:
        info("*** Autorun: waiting ~13s for Snort + dashboard to come up...\n")
        time.sleep(13)
        scen = os.path.join(PROJ, "traffic_gen", "run_scenario.py")
        info("*** Firing attack scenario from h_attacker\n")
        print(hosts["h_attacker"].cmd(
            "python3 %s --target 10.0.0.200 --victim 10.0.0.11 --gateway 10.0.0.1" % scen))

    info("\n*** Lab ready. Mininet CLI below (type 'exit' to tear down).\n")
    CLI(net)
    net.stop()


if __name__ == "__main__":
    main()
