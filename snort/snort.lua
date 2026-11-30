-- ============================================================================
-- snort.lua — Minimal Snort 3 config for the CYB334 lab IDS
--
-- This is a trimmed config that loads only what the demo needs. On a full
-- install you normally `include` the stock snort_defaults.lua; here we keep it
-- small and explicit so graders can read it.
--
-- Run:
--   snort -c snort.lua -i <iface> -A alert_fast -l ./logs
--   (or -A alert_json for the dashboard ingester — see ../dashboard/README)
-- ============================================================================

HOME_NET = '10.0.0.0/24'
EXTERNAL_NET = 'any'

-- Stream + basic inspectors so flood/scan state tracking works
stream = { }
stream_tcp = { }
stream_udp = { }

-- ARP spoofing inspector: the known-good IP<->MAC bindings for the LAN (s1).
-- The MACs are fixed in topology/small_net.py (MACS); keep the two in sync.
-- Any ARP packet claiming one of these IPs from a different MAC raises 112:4.
-- DMZ hosts (10.0.0.128/25) are not listed: their ARP stays on s2, which Snort
-- doesn't see.
arp_spoof = {
    hosts = {
        { ip = '10.0.0.1',  mac = '00:00:00:00:00:01' },  -- h_gw (LAN leg)
        { ip = '10.0.0.11', mac = '00:00:00:00:00:0b' },  -- h_client1 (victim)
        { ip = '10.0.0.12', mac = '00:00:00:00:00:0c' },  -- h_client2
        { ip = '10.0.0.66', mac = '00:00:00:00:00:42' },  -- h_attacker
    }
}

-- Load our custom rules, plus the arp_spoof inspector's built-in rules
-- (GID 112). Inspector events only become alerts when their rule is enabled.
-- 112:1 (unicast ARP request) is left off on purpose: Linux sends unicast ARP
-- requests to re-check neighbors, so it would fire on normal traffic.
ips = {
    include = 'local.rules',
    rules = [[
        alert ( gid:112; sid:2; rev:1; msg:"(arp_spoof) ethernet/ARP mismatch request for source"; )
        alert ( gid:112; sid:3; rev:1; msg:"(arp_spoof) ethernet/ARP mismatch request for destination"; )
        alert ( gid:112; sid:4; rev:1; msg:"(arp_spoof) attempted ARP cache overwrite attack"; )
    ]],
}

-- Alert outputs. alert_fast is human-readable; alert_json feeds the dashboard.
alert_fast = { file = true }
alert_json = {
    file = true,
    -- gid added so built-in alerts (e.g. 112:4) can't be confused with
    -- local.rules alerts that happen to share a sid number. eth_src/eth_dst
    -- give ARP alerts (which have no IPs) a source and destination.
    fields = 'timestamp pkt_num proto src_addr src_port dst_addr dst_port eth_src eth_dst msg gid sid'
}

network = { checksum_eval = 'none' }
