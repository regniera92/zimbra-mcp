"""Tests for the per-user session registry and client proxy."""

import pytest
from cryptography.fernet import Fernet
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

from zimbra_mcp.client import ZimbraClient
from zimbra_mcp.config import ZimbraConfig
from zimbra_mcp.crypto import StateEncryption
from zimbra_mcp.errors import ZimbraAuthError, ZimbraReauthRequiredError
from zimbra_mcp.state import StateStore
from zimbra_mcp.user_sessions import PerUserClientProxy, UserSessionRegistry, current_subject


@pytest.fixture
def config():
    return ZimbraConfig(
        url="https://zimbra.test/service/soap",
        user="",
        password="",
        multi_user=True,
        public_url="https://mcp.test",
    )


@pytest.fixture
def state(tmp_path):
    store = StateStore(tmp_path / "state.db", StateEncryption(Fernet.generate_key()))
    yield store
    store.close()


@pytest.fixture
def registry(config, state):
    return UserSessionRegistry(config, state)


def sign_in(registry, subject="user@test.com", password="pw", token="zimbra-token"):
    return registry.save_login(subject, subject, password, token)


def set_caller(subject):
    """Pretend the request carries an access token for the given subject."""
    token = AccessToken(token="at", client_id="c", scopes=[], subject=subject)
    auth_context_var.set(AuthenticatedUser(token))


class TestCurrentSubject:
    def test_reads_subject_from_access_token(self):
        set_caller("user@test.com")
        assert current_subject() == "user@test.com"

    def test_missing_token_raises(self):
        auth_context_var.set(None)
        with pytest.raises(ZimbraReauthRequiredError):
            current_subject()

    def test_token_without_subject_raises(self):
        token = AccessToken(token="at", client_id="c", scopes=[])
        auth_context_var.set(AuthenticatedUser(token))
        with pytest.raises(ZimbraReauthRequiredError):
            current_subject()


class TestUserSessionRegistry:
    def test_missing_session_raises_with_relogin_url(self, registry):
        with pytest.raises(ZimbraReauthRequiredError, match="https://mcp.test/relogin"):
            registry.client_for_subject("nobody@test.com")

    def test_client_built_from_stored_session(self, registry, state):
        sign_in(registry, token="stored-token")

        client = registry.client_for_subject("user@test.com")

        assert client.session_token == "stored-token"
        assert client.config.user == "user@test.com"
        assert client.is_connected is True

    def test_session_survives_restart(self, config, state):
        sign_in(registry=None or UserSessionRegistry(config, state), token="t")

        restarted = UserSessionRegistry(config, state)
        client = restarted.client_for_subject("user@test.com")
        assert client.session_token == "t"

    def test_save_login_persists_and_caches(self, registry, state):
        client = sign_in(registry)

        stored = state.load_user_session("user@test.com")
        assert stored == {"email": "user@test.com", "password": "pw", "token": "zimbra-token"}
        assert registry.client_for_subject("user@test.com") is client

    def test_password_not_persisted_when_disabled(self, config, state):
        config.store_passwords = False
        registry = UserSessionRegistry(config, state)

        sign_in(registry, password="secret")

        stored = state.load_user_session("user@test.com")
        assert stored["password"] is None

    def test_new_token_persisted_on_reauth(self, registry, state):
        client = sign_in(registry)

        client._on_token("refreshed-token")

        stored = state.load_user_session("user@test.com")
        assert stored["token"] == "refreshed-token"

    def test_shutdown_disconnects_clients(self, registry):
        client = sign_in(registry)
        registry.shutdown()
        assert client.is_connected is False


class TestForget:
    def test_forget_deletes_session_and_logs_out_cached_client(self, registry, state, monkeypatch):
        logged_out = []
        monkeypatch.setattr(ZimbraClient, "logout", lambda self: logged_out.append(self.session_token))
        sign_in(registry, token="tok-123")

        registry.forget("user@test.com")

        assert state.load_user_session("user@test.com") is None
        assert logged_out == ["tok-123"]
        with pytest.raises(ZimbraReauthRequiredError):
            registry.client_for_subject("user@test.com")

    def test_forget_logs_out_stored_session_when_no_client_cached(self, config, state, monkeypatch):
        logged_out = []
        monkeypatch.setattr(ZimbraClient, "logout", lambda self: logged_out.append(self.session_token))
        sign_in(UserSessionRegistry(config, state), token="stored-tok")
        restarted = UserSessionRegistry(config, state)

        restarted.forget("user@test.com")

        assert state.load_user_session("user@test.com") is None
        assert logged_out == ["stored-tok"]

    def test_forget_unknown_subject_is_noop(self, registry, monkeypatch):
        monkeypatch.setattr(ZimbraClient, "logout", lambda self: None)
        registry.forget("nobody@test.com")


class TestPerUserClientProxy:
    def test_config_is_per_user(self, registry):
        sign_in(registry)
        set_caller("user@test.com")
        proxy = PerUserClientProxy(registry)
        assert proxy.config.user == "user@test.com"

    def test_method_calls_reach_the_user_client(self, registry):
        client = sign_in(registry)
        set_caller("user@test.com")
        client.request = lambda *args, **kwargs: {"ok": True}
        proxy = PerUserClientProxy(registry)
        assert proxy.get_all_tags() == {"ok": True}

    def test_without_identity_raises(self, registry):
        auth_context_var.set(None)
        proxy = PerUserClientProxy(registry)
        with pytest.raises(ZimbraReauthRequiredError):
            proxy.get_all_tags()

    def test_auth_error_becomes_relogin_instruction(self, registry):
        client = sign_in(registry)
        set_caller("user@test.com")

        def expired(*args, **kwargs):
            raise ZimbraAuthError("session expired")

        client.request = expired
        proxy = PerUserClientProxy(registry)

        with pytest.raises(ZimbraReauthRequiredError) as excinfo:
            proxy.get_all_tags()
        message = str(excinfo.value)
        assert "https://mcp.test/relogin" in message
        assert "never ask for the password" in message
