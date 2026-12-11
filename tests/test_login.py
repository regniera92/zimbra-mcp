"""Tests for the Zimbra login pages."""

import re
from types import SimpleNamespace

import httpx
import pytest
from cryptography.fernet import Fernet
from mcp.server.auth.provider import AuthorizationParams
from mcp.server.fastmcp import FastMCP
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from zimbra_mcp.config import ZimbraConfig
from zimbra_mcp.crypto import StateEncryption
from zimbra_mcp.errors import ZimbraAuthError, ZimbraTwoFactorRequiredError
from zimbra_mcp.login import register_login_routes
from zimbra_mcp.oauth_provider import ZimbraOAuthProvider
from zimbra_mcp.state import StateStore
from zimbra_mcp.user_sessions import UserSessionRegistry

REDIRECT = "https://owui.test/oauth/clients/mcp:x/callback"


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
def setup(config, state):
    registry = UserSessionRegistry(config, state)
    provider = ZimbraOAuthProvider(config, state, registry)
    mcp = FastMCP("test-login")
    register_login_routes(mcp, provider, config, registry)
    app = mcp.streamable_http_app()
    return SimpleNamespace(config=config, state=state, registry=registry, provider=provider, app=app)


@pytest.fixture
async def client(setup):
    transport = httpx.ASGITransport(app=setup.app)
    async with httpx.AsyncClient(transport=transport, base_url="https://mcp.test") as http_client:
        yield http_client


def make_oauth_client():
    return OAuthClientInformationFull(
        client_id="client-1",
        client_secret="secret",
        redirect_uris=[AnyUrl(REDIRECT)],
        token_endpoint_auth_method="client_secret_post",
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
    )


def make_params():
    return AuthorizationParams(
        state="st-123",
        scopes=["mcp"],
        code_challenge="challenge",
        redirect_uri=AnyUrl(REDIRECT),
        redirect_uri_provided_explicitly=True,
        resource="https://mcp.test/mcp",
    )


def fake_client(token="zimbra-token"):
    return SimpleNamespace(session_token=token)


def extract_hidden(html: str, name: str) -> str:
    match = re.search(rf'name="{name}" value="([^"]+)"', html)
    assert match, f"hidden field {name} not found"
    return match.group(1)


async def start_transaction(setup) -> tuple[str, str]:
    url = await setup.provider.authorize(make_oauth_client(), make_params())
    tx = url.split("tx=")[1]
    transaction = setup.provider.get_transaction(tx)
    return tx, transaction.csrf


class TestHealth:
    async def test_health(self, client):
        response = await client.get("/health")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}


class TestLoginPage:
    async def test_get_without_tx_is_refused(self, client):
        response = await client.get("/login")
        assert response.status_code == 400
        assert "expired" in response.text.lower()

    async def test_get_renders_form_with_csrf(self, client, setup):
        tx, csrf = await start_transaction(setup)
        response = await client.get(f"/login?tx={tx}")
        assert response.status_code == 200
        assert 'name="password"' in response.text
        assert extract_hidden(response.text, "tx") == tx
        assert extract_hidden(response.text, "csrf") == csrf

    async def test_post_wrong_csrf_is_refused(self, client, setup):
        tx, _ = await start_transaction(setup)
        response = await client.post(
            "/login", data={"tx": tx, "csrf": "wrong", "email": "u@test.com", "password": "pw"}
        )
        assert response.status_code == 400
        assert "expired or invalid" in response.text

    async def test_successful_login_redirects_with_code(self, client, setup, monkeypatch):
        monkeypatch.setattr("zimbra_mcp.login._try_login", lambda *args: fake_client())
        tx, csrf = await start_transaction(setup)

        response = await client.post(
            "/login", data={"tx": tx, "csrf": csrf, "email": "User@Test.com", "password": "pw"},
            follow_redirects=False,
        )

        assert response.status_code == 302
        location = response.headers["location"]
        assert location.startswith(REDIRECT)
        assert "code=" in location
        assert "state=st-123" in location
        stored = setup.state.load_user_session("user@test.com")
        assert stored["token"] == "zimbra-token"
        assert stored["email"] == "User@Test.com"

    async def test_two_factor_required_asks_for_code(self, client, setup, monkeypatch):
        def needs_code(*args):
            raise ZimbraTwoFactorRequiredError("2FA required")

        monkeypatch.setattr("zimbra_mcp.login._try_login", needs_code)
        tx, csrf = await start_transaction(setup)

        response = await client.post(
            "/login", data={"tx": tx, "csrf": csrf, "email": "u@test.com", "password": "pw"}
        )

        assert response.status_code == 200
        assert "6-digit code" in response.text
        assert 'name="code"' in response.text

    async def test_bad_credentials_shown_on_form(self, client, setup, monkeypatch):
        def rejects(*args):
            raise ZimbraAuthError("authentication failed")

        monkeypatch.setattr("zimbra_mcp.login._try_login", rejects)
        tx, csrf = await start_transaction(setup)

        response = await client.post(
            "/login", data={"tx": tx, "csrf": csrf, "email": "u@test.com", "password": "bad"}
        )

        assert response.status_code == 200
        assert "sign-in failed" in response.text
        assert setup.state.load_user_session("u@test.com") is None

    async def test_missing_fields_keep_the_form(self, client, setup):
        tx, csrf = await start_transaction(setup)
        response = await client.post("/login", data={"tx": tx, "csrf": csrf, "email": "", "password": ""})
        assert response.status_code == 200
        assert "required" in response.text


class TestReloginPage:
    async def test_get_renders_form(self, client):
        response = await client.get("/relogin")
        assert response.status_code == 200
        assert extract_hidden(response.text, "form_token")

    async def test_post_updates_session(self, client, setup, monkeypatch):
        monkeypatch.setattr("zimbra_mcp.login._try_login", lambda *args: fake_client("new-token"))
        form_token = extract_hidden((await client.get("/relogin")).text, "form_token")

        response = await client.post(
            "/relogin",
            data={"form_token": form_token, "email": "u@test.com", "password": "pw"},
        )

        assert response.status_code == 200
        assert "Session updated" in response.text
        stored = setup.state.load_user_session("u@test.com")
        assert stored["token"] == "new-token"

    async def test_reused_form_token_is_refused(self, client, setup, monkeypatch):
        monkeypatch.setattr("zimbra_mcp.login._try_login", lambda *args: fake_client())
        form_token = extract_hidden((await client.get("/relogin")).text, "form_token")
        data = {"form_token": form_token, "email": "u@test.com", "password": "pw"}

        await client.post("/relogin", data=data)
        response = await client.post("/relogin", data=data)

        assert "Form expired" in response.text

    async def test_bad_credentials_keep_the_form(self, client, setup, monkeypatch):
        def rejects(*args):
            raise ZimbraAuthError("nope")

        monkeypatch.setattr("zimbra_mcp.login._try_login", rejects)
        form_token = extract_hidden((await client.get("/relogin")).text, "form_token")

        response = await client.post(
            "/relogin", data={"form_token": form_token, "email": "u@test.com", "password": "pw"}
        )

        assert response.status_code == 200
        assert "sign-in failed" in response.text
