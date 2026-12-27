"""Gateway software upgrade tools (read-only): options, readiness and inferred status.

ZTB has no upgrade job, status, eligibility or cancel API. Everything here is inferred from
gateway reads (live-verified on `GET /api/v3/Gateway/id/{id}`): `running_version` ("" on a gateway
never brought up), `desired_version` and `cluster_desired_version` ("" when nothing is pending),
`sw_image_status.images[]` ({version, state, status, is_default, download_status}),
`download_status.versions`, `gateway_capabilities`, `error` (free text), `health_color`,
`operational_state` and `last_poll_updated`. Release versions come in many formats (`N.N.N`,
`N.N.N+bN`, `N.N.NrcN`, ...), so they are compared for equality only, never ordered: eligibility and
required intermediate releases are always "unknown".

`readiness()` is shared with the experimental `ztb_start_cluster_upgrade` write tool. Its check
evidence holds no timestamps, so a plan built from it stays the same while the state does.
"""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from ..shaping import clean, compact, redact
from ._common import (
    READ_ONLY,
    ClusterId,
    Section,
    api_get_section,
    cluster_index,
    gather,
    now_iso,
    section_report,
    seg,
)
from .routing import TUNNEL_DOWN, TUNNEL_UP, _cluster_gateways, bgp_session, classify, cluster_bgp_peers

VERSION_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$"
FRESH_POLL = timedelta(minutes=10)
OPERATIONAL = frozenset({"active", "standby", "standalone"})
ALARM_FETCH_SIZE = 1000
BLOCKING_SEVERITIES = frozenset({"critical", "error"})
Status = Literal["pass", "fail", "unknown"]
TargetImage = Literal["active", "installed", "downloading", "failed", "absent", "unknown"]
UNKNOWN_REASON = (
    "the ZTB API publishes no upgrade paths or compatibility rules, and its version strings have no "
    "common order, so eligibility can't be determined"
)
MEMBER_FIELDS = (
    "gateway_id",
    "gateway_name",
    "vrrp_state",
    "operational_state",
    "health_color",
    "running_version",
    "desired_version",
    "cluster_desired_version",
    "last_poll_updated",
)

TargetVersion = Annotated[
    str,
    Field(
        pattern=VERSION_PATTERN, description="Target release (version_number from ztb_list_gateway_releases)"
    ),
]


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def is_fresh(value: Any, now: datetime) -> bool | None:
    """True if polled within FRESH_POLL, False if older, None if the time is missing or unreadable."""
    when = parse_time(value)
    if when is None:
        return None
    return now - when <= FRESH_POLL


def _check(name: str, status: Status, evidence: str) -> dict[str, Any]:
    return {"name": name, "status": status, "evidence": evidence}


def _label(member: dict[str, Any]) -> str:
    return str(member.get("gateway_id"))


def pending_version(member: dict[str, Any]) -> str | None:
    """The version a member is asked to move to, if it differs from what it runs."""
    running = member.get("running_version") or ""
    for key in ("desired_version", "cluster_desired_version"):
        wanted = member.get(key) or ""
        if wanted and wanted != running:
            return wanted
    return None


def _image_words(image: dict[str, Any]) -> list[str]:
    download = image.get("download_status") if isinstance(image.get("download_status"), dict) else {}
    words = (image.get("state"), image.get("status"), download.get("state"))
    return [w.casefold() for w in words if isinstance(w, str) and w]


def image_failed(member: dict[str, Any]) -> bool:
    """A failed image or download: in an image row, or in the gateway's own state.

    ZTB reports a failed download of the target as `operational_state: download-failed` (lab-seen,
    alternating with `downloading` and `standby` while it retries); the image rows stay as they were."""
    state = member.get("operational_state")
    if isinstance(state, str) and "fail" in state.casefold():
        return True
    images = ((member.get("sw_image_status") or {}).get("images")) or []
    for image in images if isinstance(images, list) else []:
        if isinstance(image, dict) and any("fail" in w for w in _image_words(image)):
            return True
    return False


def target_image(member: dict[str, Any], target: str) -> TargetImage:
    """Whether a release's image is on a gateway: active (it runs it), installed (on the appliance,
    not running), downloading, failed, absent (not in its image list) or unknown (no image list)."""
    status = member.get("sw_image_status")
    images = None
    if isinstance(status, dict):
        images = status.get("images")
    if not isinstance(images, list):
        return "unknown"
    rows = [i for i in images if isinstance(i, dict) and i.get("version") == target]
    if not rows:
        return "absent"
    words = [w for row in rows for w in _image_words(row)]
    if any("fail" in w for w in words):
        return "failed"
    if "active" in words:
        return "active"
    if "installed" in words:
        return "installed"
    if any("download" in w for w in words):
        return "downloading"
    return "unknown"


def image_presence(states: list[TargetImage]) -> str:
    """all | some | none | unknown: on how many members the target image is installed or active."""
    present = [s in ("active", "installed") for s in states]
    if states and all(present):
        return "all"
    if "unknown" in states:
        return "unknown"
    return "some" if any(present) else "none"


async def cluster_members(ctx: Context, cluster_id: int) -> dict[str, Any]:
    """Every member of a cluster with its full gateway record (GET /api/v3/Gateway/id/{id}).

    Returns {members: [merged records], complete, warnings, unread: [gateway IDs whose detail
    failed], site}. An unknown cluster is a tool error (from the HA member lookup)."""
    gateways, complete, warnings = await _cluster_gateways(ctx, cluster_id)
    ids = [g.get("gateway_id") for g in gateways if g.get("gateway_id")]
    details: list[Section] = await gather(
        *(api_get_section(ctx, f"/api/v3/Gateway/id/{seg(i)}") for i in ids)
    )
    members, unread = [], []
    for gateway, section in zip(gateways, details, strict=True):
        detail = (section.body or {}).get("result") if isinstance(section.body, dict) else None
        if section.availability != "ok" or not isinstance(detail, dict):
            unread.append(gateway.get("gateway_id"))
            members.append(dict(gateway))
            continue
        members.append({**gateway, **detail})
    members.sort(key=lambda m: str(m.get("gateway_id")))
    index = await cluster_index(ctx)
    return {
        "members": members,
        "complete": complete and not unread,
        "warnings": warnings,
        "unread": unread,
        "site": index.sites.get(cluster_id),
    }


def member_view(member: dict[str, Any], *, timestamps: bool = True) -> dict[str, Any]:
    fields = MEMBER_FIELDS if timestamps else tuple(f for f in MEMBER_FIELDS if f != "last_poll_updated")
    return compact({k: member.get(k) for k in fields})


def _version_checks(members: list[dict[str, Any]], unread: list[Any], target: str) -> list[dict[str, Any]]:
    checks = []
    if unread:
        checks.append(
            _check("no_upgrade_in_progress", "unknown", f"{len(unread)} member(s) could not be read in full")
        )
    else:
        pending = sorted(_label(m) for m in members if pending_version(m))
        if pending:
            checks.append(
                _check(
                    "no_upgrade_in_progress", "fail", f"a version change is pending on {', '.join(pending)}"
                )
            )
        else:
            checks.append(_check("no_upgrade_in_progress", "pass", "no member has a pending version"))
    at_target = [m for m in members if m.get("running_version") == target]
    if members and len(at_target) == len(members):
        checks.append(_check("not_already_at_target", "fail", f"every member already runs {target}"))
    elif at_target:
        checks.append(
            _check(
                "not_already_at_target",
                "unknown",
                f"{len(at_target)} of {len(members)} members already run {target}: an earlier upgrade may "
                "be incomplete",
            )
        )
    else:
        checks.append(_check("not_already_at_target", "pass", f"no member runs {target} yet"))
    return checks


def _member_checks(members: list[dict[str, Any]], complete: bool, now: datetime) -> list[dict[str, Any]]:
    checks = []
    if not members:
        return [_check("members_found", "fail", "the cluster has no gateways")]
    checks.append(
        _check(
            "members_found",
            "pass" if complete else "unknown",
            f"{len(members)} member(s)" + ("" if complete else "; the member list may be incomplete"),
        )
    )
    not_green = sorted(_label(m) for m in members if m.get("health_color") != "green")
    checks.append(
        _check("members_healthy", "fail", f"not green: {', '.join(not_green)}")
        if not_green
        else _check("members_healthy", "pass", "every member is green")
    )
    not_operational = sorted(_label(m) for m in members if m.get("operational_state") not in OPERATIONAL)
    checks.append(
        _check("members_operational", "fail", f"not active/standby/standalone: {', '.join(not_operational)}")
        if not_operational
        else _check("members_operational", "pass", "every member is active, standby or standalone")
    )
    freshness = {_label(m): is_fresh(m.get("last_poll_updated"), now) for m in members}
    stale = sorted(k for k, v in freshness.items() if v is False)
    unknown = sorted(k for k, v in freshness.items() if v is None)
    if stale:
        checks.append(
            _check("members_polled_recently", "fail", f"not polled in 10 minutes: {', '.join(stale)}")
        )
    elif unknown:
        checks.append(_check("members_polled_recently", "unknown", f"no poll time: {', '.join(unknown)}"))
    else:
        checks.append(_check("members_polled_recently", "pass", "every member polled within 10 minutes"))
    roles = sorted(str(m.get("vrrp_state") or "") for m in members)
    if len(members) == 1:
        ok = members[0].get("operational_state") == "standalone"
        checks.append(
            _check(
                "ha_roles",
                "pass" if ok else "fail",
                "single member, standalone" if ok else "single member, not standalone",
            )
        )
    elif len(members) == 2:
        ok = roles == ["backup", "master"]
        checks.append(
            _check(
                "ha_roles",
                "pass" if ok else "fail",
                "one master and one backup" if ok else "not one master and one backup",
            )
        )
    else:
        checks.append(
            _check("ha_roles", "unknown", f"{len(members)} members: only 1- and 2-member clusters are known")
        )
    return checks


def _alarm_check(section: Section) -> dict[str, Any]:
    if section.availability != "ok":
        return _check(
            "no_critical_alarms", "unknown", f"active alarms could not be read ({section.availability})"
        )
    result = (section.body or {}).get("result") or {}
    rows = [r for r in result.get("alarms") or [] if isinstance(r, dict)]
    total = result.get("totalAlarmsCount")
    blocking = sum(1 for r in rows if r.get("severity") in BLOCKING_SEVERITIES)
    if blocking:
        return _check("no_critical_alarms", "fail", f"{blocking} active critical/error alarm(s) at the site")
    if isinstance(total, int) and total > len(rows):
        return _check("no_critical_alarms", "unknown", "not every active alarm could be read")
    return _check("no_critical_alarms", "pass", "no active critical or error alarms at the site")


def tunnel_states(dtls: Section, ipsec: Section, gateway_ids: set[Any] | None = None) -> dict[str, Any]:
    """{availability: ok|unavailable, up, down, unknown} over a site's DTLS tunnels (of these
    gateways) and a cluster's IPsec tunnels."""
    if dtls.availability in ("unavailable", "unsupported") or ipsec.availability in (
        "unavailable",
        "unsupported",
    ):
        return {"availability": "unavailable", "up": 0, "down": 0, "unknown": 0}
    states = []
    for row in (dtls.body or {}).get("result") or [] if isinstance(dtls.body, dict) else []:
        if isinstance(row, dict) and (gateway_ids is None or row.get("gateway_id") in gateway_ids):
            states.append(classify(row.get("status"), TUNNEL_UP, TUNNEL_DOWN))
    for row in (ipsec.body or {}).get("tun_status") or [] if isinstance(ipsec.body, dict) else []:
        if isinstance(row, dict):
            states.append(classify(row.get("child_sa_status"), TUNNEL_UP, TUNNEL_DOWN))
    return {
        "availability": "ok",
        "up": states.count("up"),
        "down": states.count("down"),
        "unknown": states.count(None),
    }


def _tunnel_check(states: dict[str, Any]) -> dict[str, Any]:
    if states["availability"] != "ok":
        return _check("tunnels_up", "unknown", "tunnel status could not be read")
    if states["down"]:
        return _check("tunnels_up", "fail", f"{states['down']} tunnel(s) down")
    if states["unknown"]:
        return _check("tunnels_up", "unknown", f"{states['unknown']} tunnel(s) in an unknown state")
    if not states["up"]:
        return _check("tunnels_up", "pass", "no tunnels configured")
    return _check("tunnels_up", "pass", f"{states['up']} tunnel(s) up")


async def _every_peer_disabled(ctx: Context, cluster_id: int) -> int:
    """How many BGP peers the cluster has if every one is disabled (`enabled` is False), else 0.

    0 too when the peers can't be read in full: the check then stays failed."""
    try:
        rows, fetched = await cluster_bgp_peers(ctx, cluster_id)
    except ToolError:
        return 0
    if fetched.complete and rows and all(r.get("enabled") is False for r in rows):
        return len(rows)
    return 0


async def _bgp_check(ctx: Context, cluster_id: int, section: Section) -> dict[str, Any]:
    session = bgp_session(section)
    if "availability" in session:
        return _check("bgp_established", "unknown", "BGP status could not be read")
    if not session.get("configured"):
        return _check("bgp_established", "pass", "BGP is not configured")
    state = session.get("state")
    if state == "up":
        return _check("bgp_established", "pass", "BGP session established")
    if state == "down":
        disabled = await _every_peer_disabled(ctx, cluster_id)
        if disabled:
            return _check(
                "bgp_established",
                "pass",
                f"BGP session is not established, but all {disabled} BGP peer(s) of the cluster are disabled",
            )
        return _check("bgp_established", "fail", "BGP session is not established")
    return _check("bgp_established", "unknown", "BGP status is not a known value")


def overall_of(checks: list[dict[str, Any]]) -> str:
    statuses = {c["status"] for c in checks}
    if "fail" in statuses:
        return "blocked"
    if "unknown" in statuses:
        return "unknown"
    return "ready"


async def readiness(ctx: Context, cluster_id: int, target_version: str) -> dict[str, Any]:
    """Pre-upgrade checks for a cluster: {cluster_id, target_version, site_id, members (each with
    target_image), checks [{name, status: pass|fail|unknown, evidence}], overall:
    ready|blocked|unknown, already_at_target, target_image_present, checked_at}. Unknown counts as
    blocked for writes; target_image is information, not a check."""
    found = await cluster_members(ctx, cluster_id)
    members = found["members"]
    site = found["site"] or {}
    site_id = site.get("site_id")
    calls = [
        api_get_section(ctx, "/api/v2/Gateway/releases"),
        api_get_section(ctx, f"/api/v3/Bgp/bgpstatus/{seg(cluster_id)}"),
        api_get_section(ctx, "/api/v2/cluster/ipsec-status", {"cluster_id": cluster_id}),
    ]
    if site_id:
        calls += [
            api_get_section(
                ctx,
                "/api/v2/alarm",
                {"tab": "active", "siteId": site_id, "page": 0, "size": ALARM_FETCH_SIZE},
            ),
            api_get_section(ctx, f"/api/v3/Gateway/dtls/stats/{seg(site_id)}"),
        ]
    sections = await gather(*calls)
    releases, bgp, ipsec = sections[:3]
    missing = Section(None, "unavailable", "the cluster's site is unknown")
    alarms, dtls = sections[3:] if site_id else (missing, missing)

    checks: list[dict[str, Any]] = []
    if releases.availability != "ok":
        checks.append(_check("target_release_listed", "unknown", "the release list could not be read"))
    else:
        rows = (releases.body or {}).get("result") or []
        listed = any(isinstance(r, dict) and r.get("version_number") == target_version for r in rows)
        checks.append(
            _check(
                "target_release_listed",
                "pass" if listed else "fail",
                f"{target_version} is {'' if listed else 'not '}in ztb_list_gateway_releases",
            )
        )
    now = datetime.now(UTC)
    checks += _member_checks(members, found["complete"], now)
    if members:
        checks += _version_checks(members, found["unread"], target_version)
    checks.append(_alarm_check(alarms))
    gateway_ids = {m.get("gateway_id") for m in members}
    checks.append(_tunnel_check(tunnel_states(dtls, ipsec, gateway_ids)))
    checks.append(await _bgp_check(ctx, cluster_id, bgp))
    already = bool(members) and all(m.get("running_version") == target_version for m in members)
    images = [target_image(m, target_version) for m in members]
    out: dict[str, Any] = {
        "cluster_id": cluster_id,
        "target_version": target_version,
        "site_id": site_id,
        "members": [{**member_view(m), "target_image": i} for m, i in zip(members, images, strict=True)],
        "checks": checks,
        "overall": overall_of(checks),
        "already_at_target": already,
        "target_image_present": image_presence(images),
        "checked_at": now_iso(),
        "advisory": "readiness is inferred from gateway, alarm, tunnel and BGP reads; ZTB has no "
        "readiness or eligibility API",
    }
    if found["warnings"]:
        out["warnings"] = found["warnings"]
    return out


def _images(member: dict[str, Any]) -> list[dict[str, Any]]:
    images = ((member.get("sw_image_status") or {}).get("images")) or []
    out = []
    for image in images if isinstance(images, list) else []:
        if isinstance(image, dict):
            download = image.get("download_status") if isinstance(image.get("download_status"), dict) else {}
            out.append(
                compact(
                    {
                        "version": image.get("version"),
                        "state": image.get("state"),
                        "status": image.get("status"),
                        "is_default": image.get("is_default"),
                        "download_state": download.get("state"),
                        "received_bytes": download.get("received_bytes"),
                        "total_bytes": download.get("total_bytes"),
                    }
                )
            )
    return out


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_upgrade_options(ctx: Context, cluster_id: ClusterId) -> dict[str, Any]:
        """Show what a cluster could be upgraded to: each member's running and pending versions,
        software images on the gateway (version, state, default, download progress), and
        capabilities, plus the published releases. Eligibility and required intermediate releases
        are always "unknown" (ZTB publishes no upgrade paths). in_progress_inferred is true when a
        member has a pending version. Check a target with ztb_check_upgrade_readiness."""
        found, releases = await gather(
            cluster_members(ctx, cluster_id), api_get_section(ctx, "/api/v2/Gateway/releases")
        )
        members = []
        for m in found["members"]:
            entry = member_view(m)
            entry["images"] = _images(m)
            versions = (
                (m.get("download_status") or {}).get("versions")
                if isinstance(m.get("download_status"), dict)
                else None
            )
            if versions:
                entry["downloads"] = clean(versions)
            if isinstance(m.get("gateway_capabilities"), dict):
                entry["capabilities"] = clean(m["gateway_capabilities"])
            members.append(compact(entry))
        rows = (releases.body or {}).get("result") or [] if isinstance(releases.body, dict) else []
        rows = sorted(
            (r for r in rows if isinstance(r, dict)),
            key=lambda r: str(r.get("release_date") or ""),
            reverse=True,
        )
        out: dict[str, Any] = {
            "cluster_id": cluster_id,
            "members": members,
            "complete": found["complete"],
            "in_progress_inferred": any(pending_version(m) for m in found["members"]),
            "method": "cluster",
            "releases": [
                compact(
                    {
                        "version_number": r.get("version_number"),
                        "release_date": r.get("release_date"),
                        "eligibility": "unknown",
                    }
                )
                for r in rows
            ],
            "required_intermediate_releases": "unknown",
            "eligibility_reason": UNKNOWN_REASON,
            **section_report({"releases": releases}),
        }
        if found["warnings"]:
            out["warnings"] = found["warnings"]
        return redact(out)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_check_upgrade_readiness(
        ctx: Context, cluster_id: ClusterId, target_version: TargetVersion
    ) -> dict[str, Any]:
        """Check whether a cluster looks ready to upgrade to a release: target listed, every member
        green, operational and polled within 10 minutes, HA roles as expected (one master and one
        backup, or standalone), no upgrade pending, not already at the target, no active critical or
        error alarms at the site, tunnels up and BGP established where configured (a session that is
        down passes when every BGP peer of the cluster is disabled). Each check is
        pass, fail or unknown; overall is ready, blocked or unknown. Also says whether the target
        release's image is already on each gateway (members[].target_image: active, installed,
        downloading, failed, absent or unknown; target_image_present: all, some, none or unknown).
        Advisory only: ZTB has no readiness API."""
        return await readiness(ctx, cluster_id, target_version)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_upgrade_status(
        ctx: Context,
        cluster_id: ClusterId,
        target_version: Annotated[
            str | None,
            Field(pattern=VERSION_PATTERN, description="The release the cluster should end up on (optional)"),
        ] = None,
    ) -> dict[str, Any]:
        """Infer a cluster's upgrade state (ZTB has no upgrade job or status API). phase is
        verified only when every member runs the target, is green and operational and polled
        within 10 minutes; in_progress when a member is asked to move to the target and some aren't
        there yet; failed when a member reports a failed image or download (an image row, or
        operational_state such as download-failed) while a target is set (gateway error text is
        shown as evidence only); otherwise unknown. ZTB retries a failed download, so failed can
        alternate with in_progress. members[].target_image says whether the target's image is on
        each gateway (active, installed, downloading, failed, absent or unknown). Without
        target_version the members' pending version is used."""
        found = await cluster_members(ctx, cluster_id)
        members = found["members"]
        now = datetime.now(UTC)
        pending = sorted({p for m in members if (p := pending_version(m))})
        target = target_version
        reasons: list[str] = []
        if target is None and len(pending) == 1:
            target = pending[0]
        elif target is None and len(pending) > 1:
            reasons.append("members are asked to move to different versions")
        phase = "unknown"
        if target is None and not reasons:
            reasons.append("no target given and no member has a pending version")
        if target is not None and members:
            at_target = [m for m in members if m.get("running_version") == target]
            healthy = all(
                m.get("health_color") == "green"
                and m.get("operational_state") in OPERATIONAL
                and is_fresh(m.get("last_poll_updated"), now) is True
                for m in members
            )
            asked = [
                m for m in members if target in (m.get("desired_version"), m.get("cluster_desired_version"))
            ]
            # Only a failed image or download means failed: gateways' `error` text is free text that
            # is often set in normal operation, so it is evidence, not a verdict.
            failing = [m for m in members if image_failed(m)]
            erroring = [m for m in members if m.get("error")]
            if len(at_target) == len(members) and healthy and found["complete"]:
                phase = "verified"
            elif (asked or pending) and failing:
                phase = "failed"
                reasons.append(
                    f"{len(failing)} member(s) report a failed image or download (in members[].images or "
                    "operational_state); ZTB may keep retrying, and there is no cancel API"
                )
            elif asked and len(at_target) < len(members):
                phase = "in_progress"
                reasons.append(f"{len(at_target)} of {len(members)} member(s) run {target}")
            elif len(at_target) == len(members):
                reasons.append("every member runs the target, but not all are green, operational and fresh")
            else:
                reasons.append(
                    f"{len(at_target)} of {len(members)} member(s) run {target}; none is asked to move"
                )
            if erroring and phase != "verified":
                reasons.append(f"{len(erroring)} member(s) report error text (see members[].error)")
        members_out = []
        for m in members:
            entry = member_view(m)
            entry["at_target"] = target is not None and m.get("running_version") == target
            entry["polled_recently"] = is_fresh(m.get("last_poll_updated"), now)
            if target is not None:
                entry["target_image"] = target_image(m, target)
            if m.get("error"):
                entry["error"] = m["error"]
            entry["images"] = _images(m)
            members_out.append(compact(entry))
        out: dict[str, Any] = {
            "cluster_id": cluster_id,
            "target_version": target,
            "phase": phase,
            "inferred": True,
            "reasons": reasons,
            "members": members_out,
            "complete": found["complete"],
            "retrieved_at": now_iso(),
        }
        if found["warnings"]:
            out["warnings"] = found["warnings"]
        return redact(out)
