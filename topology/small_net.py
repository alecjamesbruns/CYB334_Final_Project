#!/usr/bin/env python3
r"""
small_net.py — Isolated small-business lab topology for CYB334 final project.

Builds a self-contained Mininet network with NO connection to the internet or
any real host. Everything in this file stays inside the Mininet namespace on a
single VM configured for Host-Only networking.

Topology
--------

          LAN  10.0.0.0/25                            DMZ  10.0.0.128/25

    h_client1  .11 --\                             /-- h_dmz  .200  (web)
    h_client2  .12 ---[ s1 ]-- .1  h_gw  .129 --[ s2 ]
    h_attacker .66 --/   |       (router)          \-- h_dns  .153  (DNS)
                         |
                       s1-mon  (mirror port: copy of every frame on s1)
                         |
                      Snort 3

  - h_client1 / h_client2 : ordinary workstations (generate legitimate traffic)
  - h_attacker            : host that runs the attack scenarios (lab only)
  - h_gw                  : router between the LAN and the DMZ (IP forwarding on)
  - h_dmz                 : "server" host running a simple HTTP service
  - h_dns                 : DNS server answering for *.lab.local
  - s1                    : LAN switch — the one the IDS watches
  - s2                    : DMZ switch

IDS placement
-------------
s1 mirrors all of its traffic to a dedicated port, s1-mon, which nothing else
is plugged into (a SPAN port). Snort listens there, so it sees every LAN
conversation — client<->client, ARP, and all LAN<->DMZ traffic on its way
through the gateway — without needing to know which host is the attacker.
s2 is deliberately not mirrored: LAN<->DMZ packets would then be seen twice
and produce duplicate alerts.

The /24 is split into two /25s so every address the rest of the lab already
uses (gateway 10.0.0.1, victim 10.0.0.11, attacker 10.0.0.66, target
10.0.0.200) stays the same, and anything configured for 10.0.0.0/24 (e.g. a
Snort HOME_NET) still covers the whole network. LAN hosts now reach the DMZ
through h_gw instead of talking to it directly.

Usage
-----
    sudo python3 small_net.py            # starts the net, drops into Mininet CLI
    sudo python3 small_net.py --test     # starts the net, runs checks, exits

Nothing here reaches outside the VM. Addresses are all RFC1918 and the switches
are not bridged to any physical NIC. The VM's own /etc/resolv.conf is left
alone (Mininet hosts share it); query the lab DNS server explicitly instead.
"""

import argparse
import os
import time

from mininet.net import Mininet
from mininet.node import OVSSwitch
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel, info

# ---- Lab address plan (all private, all inside the VM) ----------------------
LAN_GW = "10.0.0.1"     # h_gw's LAN leg (s1)
DMZ_GW = "10.0.0.129"   # h_gw's DMZ leg (s2)

NET = {
    # LAN segment, switch s1, 10.0.0.0/25
    "h_client1": "10.0.0.11/25",
    "h_client2": "10.0.0.12/25",
    "h_attacker": "10.0.0.66/25",
    "h_gw": LAN_GW + "/25",          # DMZ leg is added in configure_gateway()
    # DMZ segment, switch s2, 10.0.0.128/25
    "h_dmz": "10.0.0.200/25",
    "h_dns": "10.0.0.153/25",
}

# Switch port for each host; port N becomes interface sN-ethN (stable names).
# Fixed MACs so Snort's arp_spoof inspector has a stable gateway binding to
# trust. h_gw's LAN leg (eth0) = 00:00:00:00:00:01; the attacker's forged ARP
# claiming to be the gateway carries a different MAC, which is what trips it.
MACS = {
    "h_client1":  "00:00:00:00:00:0b",
    "h_client2":  "00:00:00:00:00:0c",
    "h_attacker": "00:00:00:00:00:42",
    "h_gw":       "00:00:00:00:00:01",   # LAN leg (eth0) — the gateway MAC Snort trusts
    "h_dmz":      "00:00:00:00:00:c8",
    "h_dns":      "00:00:00:00:00:99",
}

S1_PORTS = {"h_client1": 1, "h_client2": 2, "h_attacker": 3, "h_gw": 4}
S2_PORTS = {"h_gw": 1, "h_dmz": 2, "h_dns": 3}

# Mirror (SPAN) port Snort listens on. Keep in sync with IFACE in lab_up.sh.
MIRROR_SWITCH = "s1"
SNORT_IFACE = "s1-mon"

LINK_BW = 50  # Mbit/s: flood traffic is visible but doesn't wedge the VM

DNS_IP = NET["h_dns"].split("/")[0]
DNS_DIR = "/tmp/lab_dns"
DNS_RECORDS = {
    "www.lab.local": NET["h_dmz"].split("/")[0],
    "dns.lab.local": DNS_IP,
    "gw.lab.local": LAN_GW,
}

# Tiny DNS server (A records only, Python stdlib only), written to DNS_DIR at
# startup so the lab doesn't depend on bind9/dnsmasq being installed.
DNS_STUB = r'''"""Lab DNS stub: answers A queries for a fixed set of names.

Serve:  python3 dns_stub.py serve NAME=IP [NAME=IP ...]
Query:  python3 dns_stub.py query SERVER NAME
"""
import os, random, socket, struct, sys

PORT = int(os.environ.get("LAB_DNS_PORT", "53"))


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def parse_question(pkt):
    """Return (name, qtype, end_offset) of the first question."""
    i, labels = 12, []
    while pkt[i]:
        n = pkt[i]
        if n & 0xC0:  # compression pointer: not expected in a query
            raise ValueError("compressed qname")
        labels.append(pkt[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += n + 1
    qtype, = struct.unpack("!H", pkt[i + 1:i + 3])
    return ".".join(labels).lower(), qtype, i + 5


def serve(records):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", PORT))
    print("lab DNS stub: %d records on udp/%d" % (len(records), PORT), flush=True)
    while True:
        pkt, addr = sock.recvfrom(512)
        try:
            tid, flags, qdcount = struct.unpack("!HHH", pkt[:6])
            if qdcount != 1 or flags & 0x8000:  # one question, queries only
                continue
            name, qtype, end = parse_question(pkt)
        except (ValueError, IndexError, struct.error):
            continue
        ip = records.get(name)
        answer = b""
        if ip and qtype == 1:
            answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
                      + socket.inet_aton(ip))
        rcode = 0 if ip else 3                                 # 3 = NXDOMAIN
        rflags = 0x8000 | 0x0400 | (flags & 0x0100) | rcode    # QR, AA, echo RD
        header = struct.pack("!HHHHHH", tid, rflags, 1, 1 if answer else 0, 0, 0)
        sock.sendto(header + pkt[12:end] + answer, addr)
        print("%s asked %s -> %s" % (addr[0], name, ip or "NXDOMAIN"), flush=True)


def query(server, name):
    pkt = (struct.pack("!HHHHHH", random.randint(0, 0xFFFF), 0x0100, 1, 0, 0, 0)
           + encode_name(name) + struct.pack("!HH", 1, 1))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    sock.sendto(pkt, (server, PORT))
    resp, _ = sock.recvfrom(512)
    rcode = struct.unpack("!H", resp[2:4])[0] & 0x000F
    ancount, = struct.unpack("!H", resp[6:8])
    if rcode or not ancount:
        print("%s: no answer (rcode %d)" % (name, rcode))
        return 1
    print("%s -> %s" % (name, socket.inet_ntoa(resp[-4:])))
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "serve":
        serve(dict(arg.lower().split("=", 1) for arg in sys.argv[2:]))
    elif len(sys.argv) == 4 and sys.argv[1] == "query":
        sys.exit(query(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)
'''


def build_net():
    net = Mininet(switch=OVSSwitch, link=TCLink, controller=None)

    info("*** Adding switches\n")
    s1 = net.addSwitch("s1", failMode="standalone")   # LAN, watched by Snort
    s2 = net.addSwitch("s2", failMode="standalone")   # DMZ

    info("*** Adding hosts\n")
    hosts = {}
    for name, ip in NET.items():
        if name == "h_gw":
            route = None                      # directly connected to both /25s
        elif name in S2_PORTS:
            route = "via " + DMZ_GW
        else:
            route = "via " + LAN_GW
        hosts[name] = net.addHost(name, ip=ip, defaultRoute=route, mac=MACS[name])

    info("*** Wiring the LAN (s1) and DMZ (s2)\n")
    # Explicit ports keep interface names stable: h_gw-eth0 is the LAN leg,
    # h_gw-eth1 the DMZ leg.
    for name, port in S1_PORTS.items():
        net.addLink(hosts[name], s1, port1=0, port2=port, bw=LINK_BW)
    for name, port in S2_PORTS.items():
        net.addLink(hosts[name], s2, port1=1 if name == "h_gw" else 0,
                    port2=port, bw=LINK_BW)

    configure_gateway(hosts["h_gw"])
    return net, hosts


def configure_gateway(gw):
    """Make h_gw a router between the LAN and DMZ halves of 10.0.0.0/24."""
    info("*** Configuring h_gw as a router (%s <-> %s)\n" % (LAN_GW, DMZ_GW))
    gw.setIP(DMZ_GW + "/25", intf="h_gw-eth1")
    for setting in (
        "net.ipv4.ip_forward=1",
        # Reverse-path filtering off so the attack scenario's spoofed-source
        # packets are still forwarded (and still seen by Snort).
        "net.ipv4.conf.all.rp_filter=0",
        "net.ipv4.conf.default.rp_filter=0",
        "net.ipv4.conf.h_gw-eth0.rp_filter=0",
        "net.ipv4.conf.h_gw-eth1.rp_filter=0",
    ):
        gw.cmd("sysctl -q -w " + setting)


def add_ids_mirror(net, switch=MIRROR_SWITCH, port=SNORT_IFACE):
    """Copy every frame crossing `switch` to `port` for Snort. Call after net.start().

    The port is an OVS internal interface in the VM's root namespace. As a
    mirror output port, OVS sends it only mirrored copies and drops anything
    sent into it, so it can't leak traffic back onto the lab network.
    """
    info("*** Mirroring all %s traffic to %s for the IDS\n" % (switch, port))
    sw = net[switch]
    sw.cmd("ovs-vsctl --may-exist add-port %s %s -- set interface %s type=internal"
           " -- --id=@p get port %s"
           " -- --id=@m create mirror name=ids-%s select-all=true output-port=@p"
           " -- set bridge %s mirrors=@m" % (switch, port, port, port, switch, switch))
    # Keep the VM's own chatter (IPv6 RS/MLD, NetworkManager DHCP) off the
    # sensor interface so Snort only sees lab traffic.
    sw.cmd("nmcli device set %s managed no 2>/dev/null" % port)
    sw.cmd("sysctl -q -w net.ipv6.conf.%s.disable_ipv6=1" % port)
    sw.cmd("ip link set %s up" % port)

    mirrors = sw.cmd("ovs-vsctl --bare --columns=name list mirror").split()
    if "ids-" + switch not in mirrors:
        info("!!! WARNING: mirror on %s was not created; Snort will see nothing on %s\n"
             % (switch, port))


def label_roles(hosts):
    """Tag each host with a human-readable role for the traffic scripts."""
    hosts["h_dmz"].cmd("echo 'web server' > /tmp/role")
    hosts["h_dns"].cmd("echo 'dns server' > /tmp/role")
    hosts["h_gw"].cmd("echo 'gateway' > /tmp/role")
    hosts["h_attacker"].cmd("echo 'attacker (lab only)' > /tmp/role")


def start_services(hosts):
    """Start the DMZ services: HTTP on h_dmz, DNS on h_dns."""
    dmz = hosts["h_dmz"]
    info("*** Starting HTTP service on h_dmz:80\n")
    # Python's http.server is enough for the demo; served from a scratch dir.
    dmz.cmd("mkdir -p /tmp/www && echo '<h1>lab web server</h1>' > /tmp/www/index.html")
    dmz.cmd("cd /tmp/www && python3 -m http.server 80 &> /tmp/www/httpd.log &")

    info("*** Starting DNS service on h_dns:53\n")
    os.makedirs(DNS_DIR, exist_ok=True)
    with open(os.path.join(DNS_DIR, "dns_stub.py"), "w") as f:
        f.write(DNS_STUB)
    records = " ".join("%s=%s" % item for item in DNS_RECORDS.items())
    hosts["h_dns"].cmd("python3 %s/dns_stub.py serve %s &> %s/dns.log &"
                       % (DNS_DIR, records, DNS_DIR))


def run_checks(net, hosts):
    """Connectivity, routing, HTTP and DNS checks for --test."""
    time.sleep(1)  # let the services bind
    info("*** Running pingall\n")
    net.pingAll()
    client = hosts["h_client1"]
    info("*** Route from h_client1 to the web server: ")
    info(client.cmd("ip route get 10.0.0.200"))
    info("*** HTTP check (expect 200): ")
    info(client.cmd("python3 -c \"import urllib.request as u; "
                    "print(u.urlopen('http://10.0.0.200', timeout=3).status)\""))
    info("*** DNS check: ")
    info(client.cmd("python3 %s/dns_stub.py query %s www.lab.local" % (DNS_DIR, DNS_IP)))
    info("*** Mirror check (%s should be UP): " % SNORT_IFACE)
    info(net[MIRROR_SWITCH].cmd("ip -br link show %s" % SNORT_IFACE) or "MISSING\n")


def main():
    ap = argparse.ArgumentParser(description="CYB334 isolated lab topology")
    ap.add_argument("--test", action="store_true",
                    help="run connectivity/service checks then exit")
    args = ap.parse_args()

    setLogLevel("info")
    net, hosts = build_net()

    info("*** Starting network\n")
    net.start()
    add_ids_mirror(net)
    label_roles(hosts)
    start_services(hosts)

    if args.test:
        run_checks(net, hosts)
    else:
        info("\nLab is up. Hosts: %s\n" % ", ".join(NET.keys()))
        info("Snort interface: %s (mirror of all %s traffic)\n" % (SNORT_IFACE, MIRROR_SWITCH))
        info("From the Mininet CLI, e.g.:  h_attacker python3 ~/traffic_gen/run_scenario.py\n")
        info("DNS lookup:  h_client1 python3 %s/dns_stub.py query %s www.lab.local\n\n"
             % (DNS_DIR, DNS_IP))
        CLI(net)

    info("*** Stopping network\n")
    net.stop()


if __name__ == "__main__":
    main()