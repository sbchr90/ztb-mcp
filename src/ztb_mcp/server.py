"""ZTB MCP server: builds the MCPServer, wires the API client in, and runs a transport."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, TextIO

import httpx
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from . import __version__, prompts, resources
from .client import ZTBClient
from .config import ENV_FILE_VAR, ConfigFileError, Settings, env_file_path, load_settings
from .http_auth import BIND_ADDRESS, LOOPBACK_HOSTS, HttpConfigError, HttpSecurity, http_security
from .tools import register_all
from .tools._common import AppContext
from .tools.write import GROUPS, register_write, resolve
from .tools.write._guard import Confirmation

INSTRUCTIONS = """\
Tools for the Zscaler Zero Trust Branch (ZTB) API.
Entity model: a site contains one or more clusters; a cluster contains gateways (appliances).
Devices, groups and policies are scoped to a site, so look up the site ID first (ztb_list_sites)
when a question names a site. List tools return a trimmed summary; use the matching get tool
for full detail. Secrets and tokens are removed from all results. The resource ztb://guide/tool-map
says which tool supplies which ID."""

READ_ONLY_NOTE = "\nAll tools are read-only: this server cannot change anything in ZTB."

WRITE_NOTE = """
Some write tools are enabled (their annotations say read_only_hint=false). Use one only when the
user asked for that change. Call it with dry_run=true first and tell the user what will change.
Impactful changes show the user a confirmation prompt; if a result has status "cancelled", read
its phase: "cancelled" means the user declined (do not retry unless they ask again), "blocked"
lists blockers to resolve first, "no_change" means nothing needed to change. Pass a dry run's
plan_id as expected_plan_id to make sure the change applied is the one that was reviewed."""


def build_server(
    settings: Settings,
    *,
    http_transport: httpx.AsyncBaseTransport | None = None,
    write_tools: frozenset[str] = frozenset(),
    write_confirmation: Confirmation = "elicit",
    http: HttpSecurity | None = None,
) -> MCPServer:
    """Create the MCP server. `http_transport` lets tests swap in a mocked ZTB API.

    `write_tools` names the write tools to register (none by default; see tools.write.resolve).
    `http` turns on bearer-token authentication for the streamable-http app (see http_auth).
    """

    @asynccontextmanager
    async def lifespan(_server: MCPServer) -> AsyncIterator[AppContext]:
        async with ZTBClient(settings, transport=http_transport) as client:
            yield AppContext(client=client)

    instructions = INSTRUCTIONS + (WRITE_NOTE if write_tools else READ_ONLY_NOTE)
    auth: dict[str, Any] = {}
    if http is not None:
        auth = {"auth": http.auth_settings(), "token_verifier": http.token_verifier()}
    mcp = MCPServer(name="ztb", version=__version__, instructions=instructions, lifespan=lifespan, **auth)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # it logs every request URL at INFO
    register_all(mcp)
    register_write(mcp, write_tools, write_confirmation)
    prompts.register(mcp)
    resources.register(mcp)
    return mcp


def http_app_options(http: HttpSecurity) -> dict[str, Any]:
    """Options for MCPServer.streamable_http_app()/run(): the bind address and the Host/Origin allowlist.
    The server always binds 127.0.0.1, even for `--host localhost`: the name is never resolved, so a
    changed hosts file can't move the listener off loopback."""
    return {"host": BIND_ADDRESS, "transport_security": http.transport_security()}


def configure_audit_logging(stream: TextIO | None = None) -> None:
    """Send write audit events (one JSON line each) to stderr whatever --log-level says."""
    audit = logging.getLogger("ztb_mcp.audit")
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(logging.Formatter("%(message)s"))
    audit.handlers = [handler]
    audit.setLevel(logging.INFO)
    audit.propagate = False  # not filtered (or duplicated) by the root logger's level and handlers


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="ztb-mcp",
        description="MCP server for the Zscaler Zero Trust Branch (ZTB) API (read-only by default).",
    )
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        choices=LOOPBACK_HOSTS,
        help="streamable-http only. Loopback only: the HTTP transport must not be exposed",
    )
    parser.add_argument("--port", type=int, default=8000, help="streamable-http only")
    parser.add_argument("--log-level", default="INFO")
    parser.add_argument(
        "--enable-write-tools",
        metavar="NAMES",
        help="comma-separated write tool groups or tool names to enable "
        f"(groups: {', '.join(GROUPS)}). Default: none, the server is read-only",
    )
    parser.add_argument(
        "--write-confirmation",
        choices=["elicit", "client"],
        default="elicit",
        help="elicit (default): impactful writes ask the user via an MCP confirmation prompt and fail "
        "if the client can't show one. client: rely on the MCP client's own tool approval instead",
    )
    parser.add_argument(
        "--env-file",
        metavar="PATH",
        help="read settings from this env file instead of .env in the working directory "
        f"(default: ${ENV_FILE_VAR}, else ./.env). Use an absolute path when a client such as uvx "
        "starts the server in another directory. Never pass the API key itself on the command line",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args()
    try:
        write_tools = resolve(args.enable_write_tools)
    except ValueError as exc:
        parser.error(str(exc))

    # stdout carries the MCP protocol on stdio, so all logging goes to stderr.
    logging.basicConfig(
        level=args.log_level, stream=sys.stderr, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    configure_audit_logging()

    try:
        settings = load_settings(args.env_file)
    except ConfigFileError as exc:
        sys.exit(f"ztb-mcp: {exc}")
    except ValidationError as exc:
        # Only the setting names, never their values (pydantic's message would echo the input).
        missing = ", ".join("ZTB_" + str(e["loc"][0]).upper() for e in exc.errors())
        path, explicit = env_file_path(args.env_file)
        source = f"env file {path}" if explicit else "the environment or ./.env"
        sys.exit(
            f"ztb-mcp: invalid or missing configuration: {missing} (read from {source}). See .env.example."
        )

    http = None
    if args.transport == "streamable-http":
        try:
            http = http_security(settings.mcp_http_token, args.host, args.port)
        except HttpConfigError as exc:
            sys.exit(f"ztb-mcp: {exc}")

    if write_tools:
        logging.getLogger("ztb_mcp").warning(
            "Write tools enabled (%s confirmation): %s",
            args.write_confirmation,
            ", ".join(sorted(write_tools)),
        )
    mcp = build_server(
        settings, write_tools=write_tools, write_confirmation=args.write_confirmation, http=http
    )
    if http is None:
        mcp.run()
    else:
        mcp.run("streamable-http", port=http.port, **http_app_options(http))


if __name__ == "__main__":
    main()
