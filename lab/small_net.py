#!/usr/bin/env python3
"""
Small Mininet network: 3 internal hosts on one switch, plus an outside
host on a different subnet that connects in through a router.

    out (192.168.1.100) --- r0 --- s1 --- h1 (10.0.0.11)
                                      |-- h2 (10.0.0.12)
                                      |-- h3 (10.0.0.13)


"""
from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import Node
from mininet.cli import CLI
from mininet.log import setLogLevel


class LinuxRouter(Node):
    """A host with IP forwarding turned on, so it routes between its interfaces."""

    def config(self, **params):
        super().config(**params)
        self.cmd('sysctl -w net.ipv4.ip_forward=1')

    def terminate(self):
        self.cmd('sysctl -w net.ipv4.ip_forward=0')
        super().terminate()


class SmallNet(Topo):
    def build(self):
        # Router between the inside network (10.0.0.0/24) and the outside (192.168.1.0/24)
        r0 = self.addNode('r0', cls=LinuxRouter, ip='10.0.0.1/24')

        # Inside: one switch, three hosts, all using r0 as their gateway
        s1 = self.addSwitch('s1')
        self.addLink(s1, r0, intfName2='r0-eth1', params2={'ip': '10.0.0.1/24'})
        for i in (1, 2, 3):
            h = self.addHost(f'h{i}', ip=f'10.0.0.{10 + i}/24',
                             defaultRoute='via 10.0.0.1')
            self.addLink(h, s1)

        # Outside host on its own subnet, plugged straight into the router
        out = self.addHost('out', ip='192.168.1.100/24',
                           defaultRoute='via 192.168.1.1')
        self.addLink(out, r0, intfName2='r0-eth2', params2={'ip': '192.168.1.1/24'})


def run():
    net = Mininet(topo=SmallNet())
    net.start()

   
    CLI(net)
    net.stop()


if __name__ == '__main__':
    setLogLevel('info')
    run()