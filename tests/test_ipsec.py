from ztb_mcp.ipsec import parse_ipsec_status

ONE_SA = """zia-tunnel0: #1, ESTABLISHED, IKEv2, 1111aaaa2222bbbb_i* 3333cccc4444dddd_r
  local  'branch-1@example.com' @ 198.51.100.10[4500]
  remote '203.0.113.5' @ 203.0.113.5[4500]
  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/ECP_256
  established 5000s ago, rekeying in 9000s
  net: #3, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-256/ECP_256
    installed 1200s ago, rekeying in 2400s, expires in 3000s
    in  c0ffee01 (-|0x00000001),  12345 bytes,    67 packets,     3s ago
    out c0ffee02 (-|0x00000001),      0 bytes,     0 packets
    local  0.0.0.0/0
    remote 0.0.0.0/0"""


def test_parses_ike_and_child_sa():
    assert parse_ipsec_status(ONE_SA) == [
        {
            "name": "zia-tunnel0",
            "state": "ESTABLISHED",
            "ike_version": "IKEv2",
            "local": {"id": "branch-1@example.com", "address": "198.51.100.10", "port": 4500},
            "remote": {"id": "203.0.113.5", "address": "203.0.113.5", "port": 4500},
            "proposal": "AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/ECP_256",
            "established_seconds_ago": 5000,
            "rekey_in_seconds": 9000,
            "child_sas": [
                {
                    "name": "net",
                    "state": "INSTALLED",
                    "mode": "TUNNEL-in-UDP",
                    "proposal": "ESP:AES_GCM_16-256/ECP_256",
                    "installed_seconds_ago": 1200,
                    "rekey_in_seconds": 2400,
                    "expires_in_seconds": 3000,
                    "inbound": {"bytes": 12345, "packets": 67, "last_packet_seconds_ago": 3},
                    "outbound": {"bytes": 0, "packets": 0},
                    "local_traffic_selector": "0.0.0.0/0",
                    "remote_traffic_selector": "0.0.0.0/0",
                }
            ],
        }
    ]


def test_parses_several_ike_sas_and_drops_spis():
    text = ONE_SA + "\n" + ONE_SA.replace("zia-tunnel0: #1, ESTABLISHED", "zia-tunnel1: #2, CONNECTING")
    sas = parse_ipsec_status(text)
    assert [(sa["name"], sa["state"]) for sa in sas] == [
        ("zia-tunnel0", "ESTABLISHED"),
        ("zia-tunnel1", "CONNECTING"),
    ]
    assert "1111aaaa" not in str(sas) and "c0ffee01" not in str(sas)


def test_unknown_format_returns_none():
    assert parse_ipsec_status("tunnel is up") is None
    assert parse_ipsec_status("") is None
    assert parse_ipsec_status(None) is None
