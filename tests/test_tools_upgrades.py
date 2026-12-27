"""Upgrade read tools: options, readiness checks and inferred status (everything mocked)."""

from datetime import UTC, datetime, timedelta

from tests.conftest import SITE_ID

GW_A = "aaaaaaaa-1111-1111-1111-111111111111"
GW_B = "bbbbbbbb-2222-2222-2222-222222222222"
SITES = {
    "result": {"count": 1, "rows": [{"id": SITE_ID, "name": "branch-1", "clusters": [{"cluster_id": 7}]}]}
}
RELEASES = {
    "result": [{"version_number": "8.1.2+b5", "release_date": "2026-11-01"}, {"version_number": "8.0.0"}]
}


def fresh(minutes: float = 1) -> str:
    return (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()


def member(gid, role, state, version="8.0.0", **extra):
    return {
        "gateway_id": gid,
        "gateway_name": f"gw-{role}",
        "cluster_id": 7,
        "vrrp_state": role,
        "operational_state": state,
        "health_color": "green",
        "running_version": version,
        "desired_version": "",
        "cluster_desired_version": "",
        "last_poll_updated": fresh(),
        "error": "",
        **extra,
    }


def pair(**overrides):
    a, b = member(GW_A, "master", "active"), member(GW_B, "backup", "standby")
    for gid, changes in overrides.items():
        (a if gid == "a" else b).update(changes)
    return [a, b]


def mock_cluster(
    api, members, *, bgp=None, alarms=(), tunnels=None, releases=RELEASES, details=None, peers=(True,)
):
    """Routes for one cluster (7) at SITE_ID with these members. `details` overrides v3 records;
    `peers` gives each BGP peer's `enabled` flag."""
    api.get("/api/v2/Site/").respond(json=SITES)
    api.get("/api/v2/Gateway/").respond(json={"result": {"count": len(members), "rows": members}})
    for m in members:
        record = {
            **m,
            "sw_image_status": {
                "images": [
                    {
                        "version": m["running_version"],
                        "state": "active",
                        "is_default": True,
                        "url": "https://dl.example/img?sig=SECRET-URL",
                        "download_status": {"state": "installed"},
                    }
                ]
            },
            "gateway_capabilities": {"ztb_rfs_upgradable": True},
            "activation_link": "https://act.example/should-not-leak",
            **(details or {}).get(m["gateway_id"], {}),
        }
        api.get(f"/api/v3/Gateway/id/{m['gateway_id']}").respond(json={"result": record})
    api.get("/api/v2/Gateway/releases").respond(json=releases)
    if bgp is None:
        api.get("/api/v3/Bgp/bgpstatus/7").respond(400, json={"message": "No bgp config found"})
    else:
        api.get("/api/v3/Bgp/bgpstatus/7").respond(json={"cluster_id": "7", "status": bgp})
    rows = [
        {"id": f"peer-{i}-7", "bgp_id": f"peer-{i}", "cluster_id": 7, "enabled": on, "psk": "SECRET-PSK"}
        for i, on in enumerate(peers)
    ]
    api.get("/api/v3/Bgp/").respond(json={"result": {"count": len(rows), "rows": rows}})
    api.get("/api/v2/cluster/ipsec-status").respond(
        json={"cluster_id": 7, "tun_status": [{"child_sa_status": s} for s in (tunnels or [])]}
    )
    api.get(f"/api/v3/Gateway/dtls/stats/{SITE_ID}").respond(
        json={"result": [{"gateway_id": GW_A, "status": "up"}, {"gateway_id": "other", "status": "down"}]}
    )
    api.get("/api/v2/alarm").respond(
        json={"result": {"alarms": [{"severity": s} for s in alarms], "totalAlarmsCount": len(alarms)}}
    )


def statuses(out):
    return {c["name"]: c["status"] for c in out["checks"]}


async def test_readiness_passes_for_a_healthy_pair(api, call):
    mock_cluster(api, pair(), bgp="Established", tunnels=["Established"])
    result = await call("ztb_check_upgrade_readiness", {"cluster_id": 7, "target_version": "8.1.2+b5"})
    out = result.structured_content
    assert out["overall"] == "ready", out["checks"]
    assert set(statuses(out).values()) == {"pass"}
    assert out["already_at_target"] is False and out["site_id"] == SITE_ID
    assert "SECRET-URL" not in result.content[0].text and "should-not-leak" not in result.content[0].text


async def test_readiness_fails_and_unknowns(api, call):
    stale = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    mock_cluster(
        api,
        pair(b={"health_color": "red", "last_poll_updated": stale, "desired_version": "8.1.2+b5"}),
        bgp="Idle",
        alarms=["critical", "warning"],
        tunnels=["Down"],
    )
    out = (
        await call("ztb_check_upgrade_readiness", {"cluster_id": 7, "target_version": "9.9.9"})
    ).structured_content
    s = statuses(out)
    assert out["overall"] == "blocked"
    for name in (
        "target_release_listed",
        "members_healthy",
        "members_polled_recently",
        "no_upgrade_in_progress",
        "no_critical_alarms",
        "tunnels_up",
        "bgp_established",
    ):
        assert s[name] == "fail", name
    # no timestamps in the evidence (plans hash it)
    assert all(stale not in c["evidence"] for c in out["checks"])


async def test_readiness_unknown_when_a_member_detail_or_section_fails(api, call):
    mock_cluster(api, pair())
    api.get(f"/api/v3/Gateway/id/{GW_B}").respond(500, json={"message": "boom"})
    api.get("/api/v2/alarm").respond(503, json={"message": "unavailable"})
    out = (
        await call("ztb_check_upgrade_readiness", {"cluster_id": 7, "target_version": "8.1.2+b5"})
    ).structured_content
    s = statuses(out)
    assert out["overall"] == "unknown"
    assert s["members_found"] == "unknown" and s["no_critical_alarms"] == "unknown"
    assert s["no_upgrade_in_progress"] == "unknown"


async def test_readiness_already_at_target(api, call):
    mock_cluster(api, pair(a={"running_version": "8.1.2+b5"}, b={"running_version": "8.1.2+b5"}))
    out = (
        await call("ztb_check_upgrade_readiness", {"cluster_id": 7, "target_version": "8.1.2+b5"})
    ).structured_content
    assert out["already_at_target"] is True and statuses(out)["not_already_at_target"] == "fail"


async def test_upgrade_options_report_unknown_eligibility_and_no_urls(api, call):
    mock_cluster(api, pair(b={"desired_version": "8.1.2+b5"}))
    result = await call("ztb_get_upgrade_options", {"cluster_id": 7})
    out = result.structured_content
    assert out["in_progress_inferred"] is True
    assert out["required_intermediate_releases"] == "unknown"
    assert {r["eligibility"] for r in out["releases"]} == {"unknown"}
    assert out["releases"][0]["version_number"] == "8.1.2+b5"  # newest first
    image = out["members"][0]["images"][0]
    assert image == {"version": "8.0.0", "state": "active", "is_default": True, "download_state": "installed"}
    assert "SECRET-URL" not in result.content[0].text


async def test_upgrade_status_phases(api, call):
    target = "8.1.2+b5"
    mock_cluster(api, pair(a={"running_version": target}, b={"running_version": target}))
    done = (
        await call("ztb_get_upgrade_status", {"cluster_id": 7, "target_version": target})
    ).structured_content
    assert done["phase"] == "verified"


async def test_upgrade_status_in_progress_failed_and_unknown(api, call):
    target = "8.1.2+b5"
    mock_cluster(api, pair(a={"running_version": target}, b={"desired_version": target}))
    out = (await call("ztb_get_upgrade_status", {"cluster_id": 7})).structured_content
    assert out["phase"] == "in_progress" and out["target_version"] == target

    # Gateway error text is free text that is often set in normal operation: evidence, not a verdict.
    api.get(f"/api/v3/Gateway/id/{GW_B}").respond(
        json={"result": member(GW_B, "backup", "standby", desired_version=target, error="some error text")}
    )
    noisy = (await call("ztb_get_upgrade_status", {"cluster_id": 7})).structured_content
    assert noisy["phase"] == "in_progress"
    assert any("error text" in r for r in noisy["reasons"])

    images = {"images": [{"version": target, "state": "download_failed", "status": "", "is_default": False}]}
    api.get(f"/api/v3/Gateway/id/{GW_B}").respond(
        json={"result": member(GW_B, "backup", "standby", desired_version=target, sw_image_status=images)}
    )
    failed = (await call("ztb_get_upgrade_status", {"cluster_id": 7})).structured_content
    assert failed["phase"] == "failed"


async def test_upgrade_status_never_verified_from_desired_version_alone(api, call):
    target = "8.1.2+b5"
    mock_cluster(api, pair(a={"desired_version": target}, b={"desired_version": target}))
    out = (
        await call("ztb_get_upgrade_status", {"cluster_id": 7, "target_version": target})
    ).structured_content
    assert out["phase"] == "in_progress"
    mock_cluster(api, pair())
    idle = (await call("ztb_get_upgrade_status", {"cluster_id": 7})).structured_content
    assert idle["phase"] == "unknown" and idle["target_version"] is None


async def test_unknown_cluster_is_an_error(api, call):
    api.get("/api/v2/Site/").respond(json=SITES)
    api.get("/api/v2/Gateway/releases").respond(json=RELEASES)
    result = await call("ztb_get_upgrade_options", {"cluster_id": 99})
    assert result.is_error and "not found" in result.content[0].text


def images(*rows):
    return {
        "sw_image_status": {
            "images": [dict(zip(("version", "state", "status"), r, strict=True)) for r in rows]
        }
    }


async def test_readiness_says_whether_the_target_image_is_on_each_gateway(api, call):
    target = "8.1.2+b5"
    on_a = images(("8.0.0", "active", "active"), (target, "installed", "installed"))
    mock_cluster(api, pair(), details={GW_A: on_a})
    out = (
        await call("ztb_check_upgrade_readiness", {"cluster_id": 7, "target_version": target})
    ).structured_content
    assert {m["gateway_id"]: m["target_image"] for m in out["members"]} == {GW_A: "installed", GW_B: "absent"}
    assert out["target_image_present"] == "some"
    assert "target_image_present" not in statuses(out)  # information, not a check

    mock_cluster(api, pair(), details={GW_A: on_a, GW_B: on_a})
    both = (
        await call("ztb_check_upgrade_readiness", {"cluster_id": 7, "target_version": target})
    ).structured_content
    assert both["target_image_present"] == "all"

    mock_cluster(api, pair(), details={GW_A: on_a})
    api.get(f"/api/v3/Gateway/id/{GW_B}").respond(500, json={"message": "boom"})
    unread = (
        await call("ztb_check_upgrade_readiness", {"cluster_id": 7, "target_version": target})
    ).structured_content
    assert unread["target_image_present"] == "unknown"


async def test_upgrade_status_fails_on_a_download_failed_gateway(api, call):
    """Lab-seen: ZTB reports the failed download only in operational_state, the image rows stay
    `installed`, and it retries (downloading -> download-failed -> standby)."""
    target = "8.1.2+b5"
    on_both = images(("8.0.0", "active", "active"), (target, "installed", "installed"))
    for state, phase in (
        ("download-failed", "failed"),
        ("downloading", "in_progress"),
        ("standby", "in_progress"),
    ):
        mock_cluster(
            api,
            pair(b={"desired_version": target, "operational_state": state}),
            details={GW_A: on_both, GW_B: on_both},
        )
        out = (
            await call("ztb_get_upgrade_status", {"cluster_id": 7, "target_version": target})
        ).structured_content
        assert out["phase"] == phase, state
        assert {m["target_image"] for m in out["members"]} == {"installed"}
    assert not any("download" in r for r in out["reasons"])


def test_target_image_states():
    from ztb_mcp.tools.upgrades import target_image

    t = "8.1.2+b5"
    assert target_image({}, t) == "unknown"
    assert target_image(images(("8.0.0", "active", "active")), t) == "absent"
    assert target_image(images((t, "active", "active")), t) == "active"
    assert target_image(images((t, "installed", "installed")), t) == "installed"
    assert target_image(images((t, "downloading", "")), t) == "downloading"
    assert target_image(images((t, "download_failed", "")), t) == "failed"
    assert target_image(images((t, "staged", "")), t) == "unknown"
    row = {"version": t, "state": "", "status": "", "download_status": {"state": "downloading"}}
    assert target_image({"sw_image_status": {"images": [row]}}, t) == "downloading"


async def test_a_down_bgp_session_passes_when_every_peer_is_disabled(api, call):
    args = {"cluster_id": 7, "target_version": "8.1.2+b5"}
    mock_cluster(api, pair(), bgp="Idle", peers=(False, False))
    result = await call("ztb_check_upgrade_readiness", args)
    check = next(c for c in result.structured_content["checks"] if c["name"] == "bgp_established")
    assert check["status"] == "pass" and "all 2 BGP peer(s)" in check["evidence"]
    assert "SECRET-PSK" not in result.content[0].text

    mock_cluster(api, pair(), bgp="Idle", peers=(False, True))
    assert (
        statuses((await call("ztb_check_upgrade_readiness", args)).structured_content)["bgp_established"]
        == "fail"
    )

    mock_cluster(api, pair(), bgp="Idle", peers=())
    assert (
        statuses((await call("ztb_check_upgrade_readiness", args)).structured_content)["bgp_established"]
        == "fail"
    )

    mock_cluster(api, pair(), bgp="Idle", peers=(False,))
    api.get("/api/v3/Bgp/").respond(500, json={"message": "boom"})
    unread = (await call("ztb_check_upgrade_readiness", args)).structured_content
    assert statuses(unread)["bgp_established"] == "fail"  # peers unreadable: stays failed
