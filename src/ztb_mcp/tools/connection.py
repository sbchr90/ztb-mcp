"""Connection diagnostics."""

from typing import TypedDict

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..client import ZTBError
from ._common import READ_ONLY, get_client


class ConnectionStatus(TypedDict):
    connected: bool
    customer_name: str | None


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_check_connection(ctx: Context) -> ConnectionStatus:
        """Check that the server can log in to the ZTB API and report which tenant it is connected to.

        Use this first if other ZTB tools fail with authentication or connection errors.
        """
        client = get_client(ctx)
        try:
            await client.login(force=True)
        except ZTBError as exc:
            raise ToolError(str(exc)) from exc
        return {"connected": True, "customer_name": client.customer_name}
