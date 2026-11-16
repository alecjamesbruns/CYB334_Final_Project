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

-- ARP spoofing inspector: feed it the known good IP<->MAC bindings for the lab.
-- Fill in the attacker/gateway MACs from `h_gw ifconfig` inside Mininet.
arp_spoof = {
    hosts = {
        { ip = '10.0.0.1',   mac = 'AA:BB:CC:00:00:01' },  -- gateway (edit me)
        { ip = '10.0.0.200', mac = 'AA:BB:CC:00:00:02' },  -- dmz server (edit me)
    }
}

-- Load our custom rules
ips = {
    include = 'local.rules',
    -- 'variables' etc. would go here on a larger rule set
}

-- Alert outputs. alert_fast is human-readable; alert_json feeds the dashboard.
alert_fast = { file = true }
alert_json = {
    file = true,
    fields = 'timestamp pkt_num proto src_addr src_port dst_addr dst_port msg sid'
}
