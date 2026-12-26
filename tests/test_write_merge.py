"""merge_update v2: unset vs false/0 vs cleared, deep merge, GET->PUT names, masked and missing fields."""

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import ValidationError

from ztb_mcp.tools.write._merge import Patch, UpdateContract, deep_merge, is_masked, merge_update


class Dhcp(Patch):
    lease_time: int | None = None
    domain: str | None = None


class RulePatch(Patch):
    action: str | None = None
    log: bool | None = None
    dst_zone_group_negate: bool | None = None
    priority: int | None = None
    dhcp: Dhcp | None = None


RULE_CONTRACT = UpdateContract(
    fields=("action", "log", "dst_zone_group_negate", "priority", "dhcp", "description"),
    get_names={"dst_zone_group_negate": "dst_zone_negate"},
    clearable={"description": ""},
)
RAW_RULE = {
    "rule_id": 5,  # read-only: not in the contract, never sent back
    "action": "accept",
    "log": True,
    "dst_zone_negate": True,
    "priority": 3,
    "dhcp": {"lease_time": 3600, "domain": "branch-1.example", "options": [1, 2]},
    "description": "guest traffic",
    "updated_at": "2026-12-01T00:00:00Z",
}


def test_only_set_fields_change_and_false_and_zero_are_kept():
    update = merge_update(RAW_RULE, RulePatch(log=False, priority=0), RULE_CONTRACT)
    assert update.body == {
        "action": "accept",
        "log": False,
        "dst_zone_group_negate": True,  # read under its GET name, sent under the PUT name
        "priority": 0,
        "dhcp": RAW_RULE["dhcp"],
        "description": "guest traffic",
    }
    assert update.diff == (
        {"field": "log", "before": True, "after": False},
        {"field": "priority", "before": 3, "after": 0},
    )
    assert not update.blockers and not update.no_change


def test_explicit_null_is_rejected_not_sent():
    with pytest.raises(ToolError, match="clear_fields"):
        merge_update(RAW_RULE, RulePatch.model_validate({"action": None, "log": False}), RULE_CONTRACT)
    with pytest.raises(ToolError, match="dhcp.domain"):
        merge_update(RAW_RULE, RulePatch.model_validate({"dhcp": {"domain": None}}), RULE_CONTRACT)


def test_clear_fields_use_the_contract_value():
    update = merge_update(RAW_RULE, None, RULE_CONTRACT, clear=["description"])
    assert update.body["description"] == ""
    assert update.diff == ({"field": "description", "before": "guest traffic", "after": ""},)
    with pytest.raises(ToolError, match="can't be cleared"):
        merge_update(RAW_RULE, None, RULE_CONTRACT, clear=["action"])
    with pytest.raises(ToolError, match="both changed and cleared"):
        merge_update(RAW_RULE, DescPatch(description="x"), RULE_CONTRACT, clear=["description"])


class DescPatch(Patch):
    description: str | None = None


def test_nested_changes_are_merged_deeply():
    update = merge_update(RAW_RULE, RulePatch(dhcp=Dhcp(lease_time=600)), RULE_CONTRACT)
    assert update.body["dhcp"] == {"lease_time": 600, "domain": "branch-1.example", "options": [1, 2]}
    assert update.diff == ({"field": "dhcp.lease_time", "before": 3600, "after": 600},)
    assert deep_merge({"a": {"b": 1, "c": 2}}, {"a": {"b": 3}}) == {"a": {"b": 3, "c": 2}}


def test_unknown_keys_and_empty_patches_are_rejected():
    with pytest.raises(ValidationError):
        RulePatch.model_validate({"actoin": "reject"})
    with pytest.raises(ValidationError):
        RulePatch.model_validate({"dhcp": {"lease": 1}})  # nested models forbid extras too
    with pytest.raises(ToolError, match="Nothing to change"):
        merge_update(RAW_RULE, RulePatch(), RULE_CONTRACT)


def test_same_values_are_no_change():
    update = merge_update(RAW_RULE, RulePatch(action="accept", dst_zone_group_negate=True), RULE_CONTRACT)
    assert update.no_change and update.diff == ()


def test_missing_or_masked_fields_block_the_send():
    raw = {k: v for k, v in RAW_RULE.items() if k != "priority"} | {"description": "********"}
    update = merge_update(raw, RulePatch(log=False), RULE_CONTRACT)
    assert any(b.startswith("priority: missing") for b in update.blockers)
    assert any(b.startswith("description: the stored value is masked") for b in update.blockers)
    # changing the masked field itself is fine: the mask is not sent back
    ok = merge_update(raw | {"priority": 1}, DescPatch(description="new"), RULE_CONTRACT_DESC)
    assert not ok.blockers


RULE_CONTRACT_DESC = UpdateContract(fields=("priority", "description"))


BGP_CONTRACT = UpdateContract(
    fields=("neigh_as_number", "enabled", "password"),
    get_names={"password": "psk"},
    secret=frozenset({"password"}),
)


class BgpPatch(Patch):
    enabled: bool | None = None
    password: str | None = None


def test_stored_secret_is_sent_back_server_side_and_never_shown():
    raw = {"bgp_id": 1, "neigh_as_number": 65001, "enabled": True, "psk": "stored-psk"}
    update = merge_update(raw, BgpPatch(enabled=False), BGP_CONTRACT)
    assert update.body == {"neigh_as_number": 65001, "enabled": False, "password": "stored-psk"}
    assert "stored-psk" not in repr(update.diff)
    with pytest.raises(ToolError, match="admin UI"):
        merge_update(raw, BgpPatch(password="new"), BGP_CONTRACT)
    masked = merge_update(raw | {"psk": "*****"}, BgpPatch(enabled=False), BGP_CONTRACT)
    assert any("password" in b for b in masked.blockers)  # would overwrite the real PSK with stars


def test_sensitive_nested_values_are_redacted_in_the_diff():
    contract = UpdateContract(fields=("auth",))

    class Auth(Patch):
        user: str | None = None
        secret_key: str | None = None

    class AuthPatch(Patch):
        auth: Auth | None = None

    update = merge_update(
        {"auth": {"user": "a", "secret_key": "old"}}, AuthPatch(auth=Auth(secret_key="new")), contract
    )
    assert update.diff == ({"field": "auth.secret_key", "before": "<redacted>", "after": "<redacted>"},)


def test_is_masked():
    assert all(is_masked(v) for v in ("***", "********", "<hidden>", "REDACTED", "xxxx"))
    assert not any(is_masked(v) for v in ("", "abc", "x*y", 0, None))


# ---- regressions from the adversarial review --------------------------------------------------


class PeersPatch(Patch):
    peers: list[dict] | None = None
    bgp: dict | None = None
    name: str | None = None


PEERS_CONTRACT = UpdateContract(fields=("peers", "bgp", "name"), clearable={"bgp": None})


def test_list_and_cleared_dict_diffs_do_not_leak_nested_secrets():
    raw = {"peers": [{"ip": "10.0.0.1", "password": "s3cret-pw"}], "bgp": {"asn": 65000, "psk": "s3cret-psk"}}
    raw["name"] = "a"
    changed = merge_update(raw, PeersPatch(peers=[{"ip": "10.0.0.2"}]), PEERS_CONTRACT)
    cleared = merge_update(raw, None, PEERS_CONTRACT, clear=["bgp"])
    assert "s3cret" not in repr(changed.diff) + repr(cleared.diff)


@pytest.mark.parametrize("patch", [PeersPatch(bgp={"asn": 65001}), PeersPatch(name="b")])
def test_nested_masked_values_block_the_send(patch):
    raw = {"bgp": {"asn": 65000, "password": "********"}, "peers": [], "name": "a"}
    update = merge_update(raw, patch, PEERS_CONTRACT)
    assert any("bgp.password" in b for b in update.blockers)
