"""MCP Server for Zimbra."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, AsyncIterator, cast

from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl

from zimbra_mcp.client import ZimbraClient
from zimbra_mcp.config import ZimbraConfig
from zimbra_mcp.errors import ZimbraAuthError, ZimbraTwoFactorRequiredError
from zimbra_mcp.tools import (
    register_auth_tools,
    register_calendar_tools,
    register_contact_tools,
    register_email_tools,
    register_filter_tools,
    register_tag_tools,
)

if TYPE_CHECKING:
    from zimbra_mcp.state import StateStore
    from zimbra_mcp.user_sessions import UserSessionRegistry

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

_MULTI_USER_INSTRUCTIONS = (
    "MCP Server for Zimbra - Email, tag, calendar, and contact management. "
    "Each user is signed in with their own Zimbra account through Open Web UI. "
    "When a tool reports that the user must sign in again, give them the URL it "
    "provides and never ask for passwords or 2FA codes in chat."
)


@asynccontextmanager
async def lifespan(mcp: FastMCP) -> AsyncIterator[dict]:
    """Manage the MCP server lifecycle.

    Initializes the Zimbra connection at startup and closes it properly at shutdown.
    """
    logger.info("Starting Zimbra MCP server...")

    try:
        config = ZimbraConfig.from_env()
        client = ZimbraClient(config)

        register_email_tools(mcp, client, config)
        register_tag_tools(mcp, client)
        register_calendar_tools(mcp, client)
        register_contact_tools(mcp, client)
        register_auth_tools(mcp, client)
        register_filter_tools(mcp, client, config)
        logger.info("Tools registered: emails, tags, calendar, contacts, auth, filters")

        try:
            client.connect()
            logger.info(f"Connected to Zimbra: {config.url} as {config.user}")
        except ZimbraTwoFactorRequiredError:
            logger.info("Two-factor auth required; awaiting code via the zimbra_authenticate tool")
        except ZimbraAuthError as e:
            logger.warning(f"Initial authentication failed ({e}); use the zimbra_authenticate tool")

        yield {"client": client}

    except Exception as e:
        logger.error(f"Error during initialization: {e}")
        raise
    finally:
        if "client" in locals():
            client.disconnect()
            logger.info("Disconnected from Zimbra")


mcp = FastMCP(
    "zimbra-mcp",
    instructions="MCP Server for Zimbra - Email, tag, calendar, and contact management",
    lifespan=lifespan,
)


def build_multi_user_server(config: ZimbraConfig) -> tuple[FastMCP, StateStore, UserSessionRegistry]:
    """Build the multi-user server: Streamable HTTP, OAuth 2.1, per-user sessions.

    Each Open Web UI user signs in through the Zimbra login page; tool calls
    then run against that user's own Zimbra session.

    Returns the server together with the process-level state store and session
    registry. The streamable HTTP session manager runs the server lifespan once
    per MCP session (including idle timeouts and crashes), so nothing shared
    between sessions may be torn down there: the caller closes them at process
    exit (see run_multi_user).
    """
    from zimbra_mcp.crypto import load_or_create_encryption
    from zimbra_mcp.login import register_login_routes
    from zimbra_mcp.oauth_provider import ZimbraOAuthProvider
    from zimbra_mcp.state import StateStore
    from zimbra_mcp.toolshim import ThreadedToolRegistrar
    from zimbra_mcp.user_sessions import PerUserClientProxy, UserSessionRegistry

    state_dir = config.state_dir
    if state_dir is None:
        raise ValueError("state_dir is required in multi-user mode")
    state = StateStore(state_dir / "state.db", load_or_create_encryption(state_dir))
    registry = UserSessionRegistry(config, state)
    provider = ZimbraOAuthProvider(config, state, registry, access_token_ttl=config.access_token_ttl)

    server = FastMCP(
        "zimbra-mcp",
        instructions=_MULTI_USER_INSTRUCTIONS,
        auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(config.public_url or "http://localhost"),
            resource_server_url=AnyHttpUrl(f"{config.public_url}/mcp"),
            client_registration_options=ClientRegistrationOptions(enabled=True),
            revocation_options=RevocationOptions(enabled=True),
            validate_token_resource=True,
        ),
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=config.allowed_hosts,
            allowed_origins=config.allowed_origins,
        ),
    )

    threaded = ThreadedToolRegistrar(server)
    proxy = cast(ZimbraClient, PerUserClientProxy(registry))
    register_email_tools(threaded, proxy, config)
    register_tag_tools(threaded, proxy)
    register_calendar_tools(threaded, proxy)
    register_contact_tools(threaded, proxy)
    register_auth_tools(threaded, proxy, include_authenticate=False)
    register_filter_tools(threaded, proxy, config)
    register_login_routes(server, provider, config, registry)
    logger.info("Tools registered for multi-user mode: emails, tags, calendar, contacts, auth, filters")

    return server, state, registry


def run_multi_user(config: ZimbraConfig) -> None:
    """Serve the multi-user MCP server over Streamable HTTP."""
    import uvicorn

    server, state, registry = build_multi_user_server(config)
    logger.info(f"Serving multi-user MCP server on {config.host}:{config.port} (public URL {config.public_url})")
    try:
        uvicorn.run(server.streamable_http_app(), host=config.host, port=config.port)
    finally:
        registry.shutdown()
        state.close()


def main() -> None:
    """Main entry point."""
    config = ZimbraConfig.from_env()
    if config.multi_user:
        run_multi_user(config)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
