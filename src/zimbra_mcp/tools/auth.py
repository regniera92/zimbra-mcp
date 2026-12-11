"""MCP tools for Zimbra authentication (interactive two-factor login)."""

from typing import Any

from mcp.server.fastmcp import FastMCP

from zimbra_mcp.client import ZimbraClient
from zimbra_mcp.errors import ZimbraMCPError


def register_auth_tools(mcp: FastMCP, client: ZimbraClient, include_authenticate: bool = True) -> None:
    """Register authentication tools.

    These drive interactive two-factor login: the user supplies a current TOTP
    code, the client completes the SOAP ``AuthRequest``, and the resulting
    session token is reused by every other tool until it expires.

    In multi-user mode ``include_authenticate`` is False: credentials are
    collected by the server's login page, never through the model.

    Args:
        mcp: FastMCP instance
        client: Zimbra client
        include_authenticate: Register the zimbra_authenticate tool (two-factor
            login). Disable when credentials must not pass through the chat.
    """

    if include_authenticate:

        @mcp.tool()
        def zimbra_authenticate(code: str) -> dict[str, Any]:
            """Complete Zimbra two-factor login with a current authenticator code.

            Call this when another tool reports that authentication is required.
            Ask the user for the current 6-digit code from their authenticator app
            and pass it here. Re-run when the session expires.

            Args:
                code: Current 6-digit TOTP code from the user's authenticator app.

            Returns:
                Authentication status and the account it applies to.
            """
            client.authenticate(totp_code=code.strip())
            return {
                "status": "authenticated",
                "user": client.config.user,
            }

    @mcp.tool()
    def zimbra_auth_status() -> dict[str, Any]:
        """Report whether there is an active authenticated Zimbra session.

        Returns:
            Whether a session token is held and the configured account.
        """
        try:
            return {"authenticated": client.is_connected, "user": client.config.user}
        except ZimbraMCPError as e:
            return {"authenticated": False, "user": None, "error": str(e)}
