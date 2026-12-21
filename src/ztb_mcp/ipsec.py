"""Parse the IPsec status text ZTB returns (strongSwan `swanctl --list-sas` output).

Example input (one IKE SA with one child SA):

    zia-tunnel0: #1, ESTABLISHED, IKEv2, 1111aaaa2222bbbb_i* 3333cccc4444dddd_r
      local  'branch@example.com' @ 198.51.100.10[4500]
      remote '203.0.113.5' @ 203.0.113.5[4500]
      AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/ECP_256
      established 5000s ago, rekeying in 9000s
      net: #3, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-256/ECP_256
        installed 1200s ago, rekeying in 2400s, expires in 3000s
        in  c0ffee01 (-|0x00000001),      0 bytes,     0 packets
        out c0ffee02 (-|0x00000001),      0 bytes,     0 packets
        local  0.0.0.0/0
        remote 0.0.0.0/0

SPIs and mark values are dropped: they identify the SA on the wire but mean nothing to a
reader. `parse_ipsec_status` returns None when the text doesn't look like this format, so
callers can fall back to the raw text and nothing is lost.
"""

from __future__ import annotations

import re
from typing import Any

_IKE_HEADER = re.compile(r"^(?P<name>[^\s:]+): #\d+, (?P<state>[A-Z_]+), (?P<version>IKEv\d)\b")
_ENDPOINT = re.compile(r"^(?P<side>local|remote)\s+'(?P<id>[^']*)' @ (?P<addr>\S+?)\[(?P<port>\d+)\]")
_CHILD_HEADER = re.compile(
    r"^(?P<name>[^\s:]+): #\d+, reqid \d+, (?P<state>[A-Z_]+), (?P<mode>[A-Za-z-]+), (?P<proposal>\S+)"
)
_TRAFFIC = re.compile(
    r"^(?P<dir>in|out)\s+\S+.*?(?P<bytes>\d+) bytes,\s+(?P<packets>\d+) packets(?:,\s+(?P<ago>\d+)s ago)?"
)
_SELECTOR = re.compile(r"^(?P<side>local|remote)\s+(?P<ts>\S.*)$")
_TIMER = re.compile(r"(established|installed|rekeying in|reauth in|expires in) (\d+)s")
_TIMER_KEYS = {
    "established": "established_seconds_ago",
    "installed": "installed_seconds_ago",
    "rekeying in": "rekey_in_seconds",
    "reauth in": "reauth_in_seconds",
    "expires in": "expires_in_seconds",
}


def _timers(line: str) -> dict[str, int]:
    return {_TIMER_KEYS[k]: int(v) for k, v in _TIMER.findall(line)}


def parse_ipsec_status(text: str) -> list[dict[str, Any]] | None:
    """Parse swanctl SA listing text into IKE SAs with their child SAs, or None if unrecognized."""
    if not isinstance(text, str) or not text.strip():
        return None
    sas: list[dict[str, Any]] = []
    ike: dict[str, Any] | None = None
    child: dict[str, Any] | None = None

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        indent = len(raw) - len(raw.lstrip())
        if indent == 0:
            match = _IKE_HEADER.match(line)
            if not match:
                return None  # not the format we know: let the caller keep the raw text
            ike = {
                "name": match["name"],
                "state": match["state"],
                "ike_version": match["version"],
                "child_sas": [],
            }
            child = None
            sas.append(ike)
            continue
        if ike is None:
            return None

        if (header := _CHILD_HEADER.match(line)) and indent <= 2:
            child = {
                "name": header["name"],
                "state": header["state"],
                "mode": header["mode"],
                "proposal": header["proposal"],
            }
            ike["child_sas"].append(child)
        elif child is None:
            if endpoint := _ENDPOINT.match(line):
                ike[endpoint["side"]] = {
                    "id": endpoint["id"],
                    "address": endpoint["addr"],
                    "port": int(endpoint["port"]),
                }
            elif timers := _timers(line):
                ike.update(timers)
            elif "/" in line and " " not in line:
                ike["proposal"] = line
        else:
            if traffic := _TRAFFIC.match(line):
                stats: dict[str, Any] = {"bytes": int(traffic["bytes"]), "packets": int(traffic["packets"])}
                if traffic["ago"]:
                    stats["last_packet_seconds_ago"] = int(traffic["ago"])
                child[f"{traffic['dir']}bound"] = stats
            elif timers := _timers(line):
                child.update(timers)
            elif selector := _SELECTOR.match(line):
                child[f"{selector['side']}_traffic_selector"] = selector["ts"]

    return sas or None
