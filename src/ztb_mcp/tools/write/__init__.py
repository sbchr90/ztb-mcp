"""Opt-in write tools. Nothing here is registered unless the operator names it in
`--enable-write-tools` (group names or tool names). Every write goes through `_guard.execute()`."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

from . import configuration, devices, diagnostics, groups, policies, recovery, routing, triage, upgrades
from ._guard import Confirmation, WriteOptions

# The write groups this server is designed around. A group only becomes a valid
# --enable-write-tools value once a module implements it (its TOOLS tuple is not empty).
KNOWN_GROUPS = (
    "triage",
    "configuration",
    "groups",
    "policies",
    "routing",
    "upgrades",
    "recovery",
    "diagnostics",
    "devices",
)
MODULES = [triage, groups, policies, configuration, routing, upgrades, recovery, diagnostics, devices]
GROUPS: dict[str, tuple[str, ...]] = {m.GROUP: m.TOOLS for m in MODULES if m.TOOLS}
ALL_TOOLS: frozenset[str] = frozenset(t for tools in GROUPS.values() for t in tools)


def resolve(spec: str | None) -> frozenset[str]:
    """Turn "triage,ztb_ignore_alarms" into tool names. Unknown names raise ValueError.

    There is deliberately no "all": enabling every write tool means naming every group.
    """
    names: set[str] = set()
    for raw in (spec or "").split(","):
        name = raw.strip()
        if not name:
            continue
        if name in GROUPS:
            names.update(GROUPS[name])
        elif name in ALL_TOOLS:
            names.add(name)
        elif name in KNOWN_GROUPS:
            raise ValueError(
                f"write tool group {name!r} has no tools yet (available: {', '.join(sorted(GROUPS))})"
            )
        else:
            known = ", ".join(sorted(GROUPS))
            raise ValueError(f"unknown write tool or group {name!r} (groups: {known})")
    return frozenset(names)


def register_write(mcp: MCPServer, enabled: frozenset[str], confirmation: Confirmation = "elicit") -> None:
    unknown = enabled - ALL_TOOLS
    if unknown:
        raise ValueError(f"unknown write tools: {', '.join(sorted(unknown))}")
    if not enabled:
        return
    options = WriteOptions(enabled=enabled, confirmation=confirmation)
    for module in MODULES:
        module.register(mcp, options)
