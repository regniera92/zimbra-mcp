"""Tests for the server entry points."""

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from zimbra_mcp.config import ZimbraConfig
from zimbra_mcp.server import build_multi_user_server


def make_config(tmp_path, **overrides) -> ZimbraConfig:
    params = dict(
        url="https://zimbra.test/service/soap",
        user="",
        password="",
        multi_user=True,
        public_url="https://mcp.test",
        state_dir=tmp_path,
    )
    params.update(overrides)
    return ZimbraConfig(**params)


class TestMultiUserTransportSecurity:
    def test_dns_rebinding_protection_enabled(self, tmp_path):
        server, _, _ = build_multi_user_server(make_config(tmp_path))
        security = server.settings.transport_security
        assert security is not None
        assert security.enable_dns_rebinding_protection is True

    def test_public_url_derived_lists_are_used(self, tmp_path):
        server, _, _ = build_multi_user_server(make_config(tmp_path))
        security = server.settings.transport_security
        assert "mcp.test" in security.allowed_hosts
        assert "mcp.test:*" in security.allowed_hosts
        assert "https://mcp.test" in security.allowed_origins

    def test_explicit_lists_replace_derived_ones(self, tmp_path):
        cfg = make_config(
            tmp_path, allowed_hosts=["edge.test"], allowed_origins=["https://owui.test"],
        )
        server, _, _ = build_multi_user_server(cfg)
        security = server.settings.transport_security
        assert security.allowed_hosts == ["edge.test"]
        assert security.allowed_origins == ["https://owui.test"]

    def test_invalid_lists_fail_at_startup(self, tmp_path):
        with pytest.raises(ValueError, match="ZIMBRA_ALLOWED_ORIGINS"):
            build_multi_user_server(make_config(tmp_path, allowed_origins=["mcp.test"]))


class TestRevocationEndpoint:
    def test_revocation_options_are_enabled(self, tmp_path):
        server, _, _ = build_multi_user_server(make_config(tmp_path))
        options = server.settings.auth.revocation_options
        assert options is not None
        assert options.enabled is True

    def test_revoke_route_is_served(self, tmp_path):
        server, _, _ = build_multi_user_server(make_config(tmp_path))
        paths = {getattr(route, "path", None) for route in server.streamable_http_app().routes}
        assert "/revoke" in paths


class TestProcessLevelState:
    def test_build_returns_state_and_registry(self, tmp_path):
        server, state, registry = build_multi_user_server(make_config(tmp_path))
        state.save_user_session("alice", {"token": "t"})
        assert state.load_user_session("alice") == {"token": "t"}

    async def test_state_survives_mcp_session_teardown(self, tmp_path):
        """The streamable HTTP session manager runs the server lifespan once per
        MCP session; a per-session teardown used to close the shared state
        store, and every later OAuth call failed on a closed database."""
        server, state, registry = build_multi_user_server(make_config(tmp_path))
        registry.save_login("alice", "alice@example.com", "pw", "tok")

        async with create_connected_server_and_client_session(server) as session:
            tools = await session.list_tools()
        assert tools.tools

        assert state.load_user_session("alice") is not None
        assert registry.client_for_subject("alice").session_token == "tok"
