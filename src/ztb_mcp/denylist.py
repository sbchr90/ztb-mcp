"""Requests no write tool may ever send, checked by the write guard before anything goes out.

Kept outside `tools/write/` so the static test that scans write modules for forbidden paths
(tests/test_write_framework.py) doesn't trip over this list itself.

- Mass or "all" endpoints: they act on every object at once, so one mistake has no bound.
- Credential-producing, identity and tenant-wide settings endpoints.
- Machine-to-machine endpoints the gateways or other services call, never an admin.
- Operations with undocumented or unrecoverable semantics: per-gateway upgrades (they need HA
  sequencing), image download/stage/activate, version restore, fail-open, network enforcement and
  isolation state transitions, cluster-wide OSPF delete, and CSV imports (including the device
  asset CSV).
- Device requests that quarantine, change enforcement, create, inject discovery data or delete: the
  bulk device PATCH (its body carries `is_quarantined` and `protection`), the per-device status
  PATCH, device create, MAC quarantine, the device protection policy, NSG channel assignment,
  discovered-attribute writes, gateway-reported threats and scans, and bulk deletes.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

import httpx

_ANY_METHOD = re.compile(
    r"api-key-auth|/api/v2/auth/|/pse/certs|terminalsession|password-reset|activation|/broker/"
    r"|bulkAcknowledgeAll|bulkIgnoreAll|delete/all|removeunusedgroups|/group-policies/import"
    r"|clearhitcount|/secure-dns|/ClusterGateway/|/api/v3/pub/|bgpstatusall|updateVrrpState"
    r"|/cluster/ipsec-status|execute-cmd|troubleshoot/publish|bulk-update-tenants-releases"
    r"|/gwimages/|reset-kibana-credentials|/nsg/secrets|devices/bulk-update|isp-speed-test|cmd-response"
    r"|/api/v2/cluster/restore|/api/v2/cluster/download|/api/v2/Gateway/upgrade|sw_image_update"
    r"|initiateFailOpen|/Network/state-transition/|/importexport/upload/|assets-csv",
    re.IGNORECASE,
)
# (method, path pattern): the same path may be fine with another method or with an ID.
_BY_METHOD: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (method, re.compile(pattern, re.IGNORECASE))
    for method, pattern in (
        ("DELETE", r"^/api/v[23]/(access/)?groups/?$"),  # every group
        ("DELETE", r"^/api/v[23]/(access/)?group-policy-rules/?$"),  # every rule of a site/policy
        ("DELETE", r"^/api/v2/group-policies/?$"),  # every policy
        ("DELETE", r"^/api/v2/group-policies/bulk/?$"),
        ("DELETE", r"^/api/v3/Staticroute/config/[^/]+/?$"),  # every static route of a cluster
        ("PUT", r"^/api/v3/settings/?$"),  # tenant-wide settings, carries API tokens and passwords
        ("PUT", r"^/api/v2/group-membership/?$"),
        ("POST", r"/vrrp/vrrpstatus"),  # gateways report their VRRP state here
        ("POST", r"^/api/v3/Bgp/bgpstatus/?$"),  # gateways report their BGP state here (deprecated)
        ("DELETE", r"^/api/v3/templates/[^/]+/policies/?$"),  # every listed policy of a template
        ("PUT", r"^/api/v2/integrations/global/private-dns-servers/?$"),  # tenant-wide DNS
        ("DELETE", r"^/api/v3/Bgp/[^/]+/?$"),  # deprecated peer delete (HTTP 500); use Bgp/config
        ("PATCH", r"^/api/v2/Network/enforcement"),  # turns enforcement off or on for networks
        ("DELETE", r"^/api/v3/Ospf/config/"),  # every OSPF setting of a cluster
        ("DELETE", r"^/api/v3/device/?$"),  # bulk device delete
        ("PATCH", r"^/api/v3/device/?$"),  # bulk attributes, carries quarantine and protection
        ("PATCH", r"^/api/v2/devices/[^/]+/?$"),  # device enforcement status (Airgapped) and assignment
        ("DELETE", r"^/api/v2/device-attributes/?$"),  # every device's discovered attributes
        ("POST", r"^/api/v2/device-attributes/?$"),  # injects discovered (mDNS) attributes
        ("PUT", r"^/api/v2/device-attributes/device_ip/"),  # rewrites a device's discovered attributes
        ("DELETE", r"^/api/v2/device-attributes/device_ip/"),
        ("POST", r"^/api/v3/device/?$"),  # creates devices (NSG inventory)
        ("PUT", r"^/api/v2/groups/quarantine-mac/?$"),  # quarantines MAC addresses
        ("POST", r"^/api/v2/group-policies/device-protection/policies/?$"),  # device protection policy
        ("PATCH", r"^/api/v3/settings/nsg/channels/[^/]+/devices/?$"),  # bulk channel assignment
        ("PUT", r"^/api/v3/settings/nsg/channels/"),  # tenant-wide NSG channel settings
        ("DELETE", r"^/api/v3/settings/nsg/channels/"),
        ("POST", r"^/api/v3/pbr/interface-monitoring/status/?$"),  # gateway-reported link telemetry
        ("POST", r"^/api/v2/compromised-device/insert/?$"),  # threat reports come from the gateways
        ("POST", r"^/api/v2/scanned-devices/?$"),  # scan results come from the gateways
        ("DELETE", r"^/api/v2/Gateway/interface/"),  # removes a gateway interface, no undo
        ("POST", r"^/api/v2/Gateway/interfaces/?$"),  # replaces a gateway's interface inventory
    )
)
# Writes addressed by name: names aren't unique identifiers (ZTB answers them inconsistently), so
# write tools address groups and policies by ID only.
_BY_METHOD += tuple(
    (method, re.compile(pattern, re.IGNORECASE))
    for method in ("POST", "PUT", "PATCH", "DELETE")
    for pattern in (r"^/api/v[23]/groups/name/", r"^/api/v2/group-policies/name/")
)


_SLASHES = re.compile(r"/{2,}")


def forbidden(method: str, path: str) -> str | None:
    """Why this request must never be sent, or None if it may be."""
    raw = path.split("?", 1)[0]
    # Match what will actually be requested: httpx removes dot segments ("/groups/." -> "/groups"),
    # and a server may decode %2E or %2F. Check every form, so no spelling slips past the list.
    # Servers commonly treat "//" as "/", so repeated slashes are collapsed as well.
    forms = {
        raw,
        httpx.URL("http://ztb" + raw).path,
        unquote(raw),
        httpx.URL("http://ztb" + unquote(raw)).path,
    }
    forms |= {_SLASHES.sub("/", f) for f in forms}
    forms |= {httpx.URL("http://ztb" + f).path for f in set(forms)}
    for form in sorted(forms):
        reason = _check(method, form)
        if reason:
            return reason
    return None


def _check(method: str, path: str) -> str | None:
    if _ANY_METHOD.search(path):
        return f"{path} is a forbidden endpoint for write tools"
    for denied_method, pattern in _BY_METHOD:
        if method.upper() == denied_method and pattern.search(path):
            return f"{method.upper()} {path} is a forbidden (mass, settings or machine-to-machine) request"
    return None
