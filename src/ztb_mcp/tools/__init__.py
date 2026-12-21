"""Tool registration. Each module groups the tools for one ZTB area."""

from mcp.server.mcpserver import MCPServer

from . import (
    alarms,
    connection,
    devices,
    gateways,
    policies,
    recommendations,
    routing,
    sites,
    telemetry,
)

MODULES = [connection, sites, gateways, routing, telemetry, alarms, devices, policies, recommendations]


def register_all(mcp: MCPServer) -> None:
    for module in MODULES:
        module.register(mcp)
