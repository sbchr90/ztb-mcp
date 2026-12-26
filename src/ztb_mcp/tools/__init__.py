"""Tool registration. Each module groups the tools for one ZTB area."""

from mcp.server.mcpserver import MCPServer

from . import (
    alarms,
    connection,
    devices,
    gateways,
    health,
    networks,
    policies,
    recommendations,
    routing,
    sites,
    telemetry,
    upgrades,
)

MODULES = [
    connection,
    sites,
    gateways,
    networks,
    routing,
    upgrades,
    health,
    telemetry,
    alarms,
    devices,
    policies,
    recommendations,
]


def register_all(mcp: MCPServer) -> None:
    for module in MODULES:
        module.register(mcp)
