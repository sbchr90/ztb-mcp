"""ZTB MCP server: builds the MCPServer, wires the API client in, and runs a transport."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from . import __version__
from .client import ZTBClient
from .config import Settings
from .tools import register_all
from .tools._common import AppContext

INSTRUCTIONS = """\
Read-only tools for the Zscaler Zero Trust Branch (ZTB) API.
Entity model: a site contains one or more clusters; a cluster contains gateways (appliances).
Devices, groups and policies are scoped to a site, so look up the site ID first (ztb_list_sites)
when a question names a site. List tools return a trimmed summary; use the matching get tool
for full detail. Secrets and tokens are removed from all results."""


def build_server(settings: Settings, *, http_transport: httpx.AsyncBaseTransport | None = None) -> MCPServer:
    """Create the MCP server. `http_transport` lets tests swap in a mocked ZTB API."""

    @asynccontextmanager
    async def lifespan(_server: MCPServer) -> AsyncIterator[AppContext]:
        async with ZTBClient(settings, transport=http_transport) as client:
            yield AppContext(client=client)

    mcp = MCPServer(name="ztb", version=__version__, instructions=INSTRUCTIONS, lifespan=lifespan)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # it logs every request URL at INFO
    register_all(mcp)
    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="ztb-mcp", description="Read-only MCP server for the Zscaler Zero Trust Branch (ZTB) API."
    )
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1", help="streamable-http only")
    parser.add_argument("--port", type=int, default=8000, help="streamable-http only")
    parser.add_argument("--log-level", default="INFO")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args()

    # stdout carries the MCP protocol on stdio, so all logging goes to stderr.
    logging.basicConfig(level=args.log_level, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")

    try:
        settings = Settings()
    except ValidationError as exc:
        missing = ", ".join("ZTB_" + str(e["loc"][0]).upper() for e in exc.errors())
        sys.exit(f"ztb-mcp: invalid or missing configuration: {missing}. See .env.example.")

    mcp = build_server(settings)
    if args.transport == "stdio":
        mcp.run()
    else:
        mcp.run("streamable-http", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
