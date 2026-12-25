"""Connection diagnostics."""

from typing import Literal, TypedDict

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..client import ZTBError
from ._common import READ_ONLY, get_client


class ConnectionStatus(TypedDict):
    connected: bool
    customer_name: str | None
    tenant_ref: str | None
    tenant_ref_source: Literal["customer_id", "customer_name", "unavailable"]


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_check_connection(ctx: Context) -> ConnectionStatus:
        """Check that the server can log in to the ZTB API and report which tenant it is connected to.

        tenant_ref is a stable, opaque tenant identifier (a hash of the API host and the tenant's
        customer ID); write tool plans carry it too. Use this first if other ZTB tools fail with
        authentication or connection errors.
        """
        client = get_client(ctx)
        try:
            await client.login(force=True)
        except ZTBError as exc:
            raise ToolError(str(exc)) from exc
        return {
            "connected": True,
            "customer_name": client.customer_name,
            "tenant_ref": client.tenant_ref,
            "tenant_ref_source": client.tenant_ref_source,
        }
