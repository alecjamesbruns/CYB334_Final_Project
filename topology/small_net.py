#!/usr/bin/env python3
r"""
small_net.py — Isolated small-business lab topology for CYB334 final project.

Builds a self-contained Mininet network with NO connection to the internet or
any real host. Everything in this file stays inside the Mininet namespace on a
single VM configured for Host-Only networking.

Topology
--------

        h_client1 ---\
                      \
        h_client2 -----[ s1 ]---- h_gw ---- h_dmz (web + dns server)
                      /     \
        h_attacker --/       \--- (Snort 3 listens on s1 via a mirrored port)

  - h_client1 / h_client2 : ordinary workstations (generate legitimate traffic)
  - h_dmz                 : "server" host running a simple HTTP service + DNS stub
  - h_gw                  : gateway/router between the client segment and the DMZ
  - h_attacker            : host that runs the attack scenarios (lab only)
  - s1                    : the switch the IDS watches

Snort 3 runs on the VM and sniffs s1 (or a host interface attached to s1). Because
Mininet runs all hosts in one VM, Snort sees the traffic crossing s1.

Usage
-----
    sudo python3 small_net.py            # starts the net, drops into Mininet CLI
    sudo python3 small_net.py --test     # starts the net, runs pingall, exits

Nothing here reaches outside the VM. Addresses are all RFC1918 and the switch is
not bridged to any physical NIC.
"""

import argparse
from mininet.net import Mininet
from mininet.node import OVSSwitch, Host
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel, info

# ---- Lab address plan (all private, all inside the VM) ----------------------
NET = {
    "h_client1": "10.0.0.11/24",
    "h_client2": "10.0.0.12/24",
    "h_attacker": "10.0.0.66/24",
    "h_gw": "10.0.0.1/24",
    "h_dmz": "10.0.0.200/24",
}


def build_net():
    net = Mininet(switch=OVSSwitch, link=TCLink, controller=None)

    info("*** Adding switch\n")
    s1 = net.addSwitch("s1", failMode="standalone")

    info("*** Adding hosts\n")
    hosts = {}
    for name, ip in NET.items():
        hosts[name] = net.addHost(name, ip=ip)

    info("*** Wiring hosts to the switch\n")
    for name in NET:
        # modest link shaping so flood traffic is visible but doesn't wedge the VM
        net.addLink(hosts[name], s1, cls=TCLink, bw=50)

    return net, hosts


def label_roles(hosts):
    """Tag each host with a human-readable role for the traffic scripts."""
    hosts["h_dmz"].cmd("echo 'web+dns server' > /tmp/role")
    hosts["h_gw"].cmd("echo 'gateway' > /tmp/role")
    hosts["h_attacker"].cmd("echo 'attacker (lab only)' > /tmp/role")


def start_services(hosts):
    """Start a tiny HTTP server on the DMZ host so there is something to talk to."""
    dmz = hosts["h_dmz"]
    info("*** Starting HTTP service on h_dmz:80\n")
    # Python's http.server is enough for the demo; served from a scratch dir.
    dmz.cmd("mkdir -p /tmp/www && echo '<h1>lab web server</h1>' > /tmp/www/index.html")
    dmz.cmd("cd /tmp/www && python3 -m http.server 80 &> /tmp/www/httpd.log &")


def main():
    ap = argparse.ArgumentParser(description="CYB334 isolated lab topology")
    ap.add_argument("--test", action="store_true",
                    help="run connectivity test then exit")
    args = ap.parse_args()

    setLogLevel("info")
    net, hosts = build_net()

    info("*** Starting network\n")
    net.start()
    label_roles(hosts)
    start_services(hosts)

    if args.test:
        info("*** Running pingall\n")
        net.pingAll()
    else:
        info("\nLab is up. Hosts: %s\n" % ", ".join(NET.keys()))
        info("From the Mininet CLI, e.g.:  h_attacker python3 ~/traffic_gen/run_scenario.py\n\n")
        CLI(net)

    info("*** Stopping network\n")
    net.stop()


if __name__ == "__main__":
    main()
