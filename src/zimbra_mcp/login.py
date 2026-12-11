"""Zimbra login pages for the multi-user OAuth flow.

The OAuth /authorize endpoint redirects the browser here; the form collects
the user's Zimbra credentials (and TOTP code when the account requires 2FA),
which are validated against Zimbra directly. Credentials travel only between
the browser and this server - never through the model or the chat.
"""

import html
import secrets
import time
from dataclasses import replace
from typing import Any

import anyio
from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from zimbra_mcp.client import ZimbraClient
from zimbra_mcp.config import ZimbraConfig
from zimbra_mcp.errors import ZimbraAuthError, ZimbraConnectionError, ZimbraTwoFactorRequiredError
from zimbra_mcp.oauth_provider import ZimbraOAuthProvider
from zimbra_mcp.user_sessions import UserSessionRegistry

_NO_STORE = {"Cache-Control": "no-store"}
_FORM_TOKEN_TTL = 600

_STYLE = """
body { font-family: system-ui, sans-serif; background: #f5f6f8; display: grid;
       place-items: center; min-height: 100vh; margin: 0; }
.card { background: #fff; border-radius: 8px; box-shadow: 0 1px 4px rgba(0,0,0,.12);
        padding: 2rem; width: min(24rem, 90vw); }
h1 { font-size: 1.2rem; margin: 0 0 .4rem; }
p.sub { color: #5f6368; font-size: .85rem; margin: 0 0 1rem; }
label { display: block; font-size: .85rem; margin: .8rem 0 .2rem; }
input { width: 100%; box-sizing: border-box; padding: .5rem; border: 1px solid #ccc;
        border-radius: 4px; font-size: 1rem; }
button { margin-top: 1.2rem; width: 100%; padding: .6rem; border: 0; border-radius: 4px;
         background: #1a73e8; color: #fff; font-size: 1rem; cursor: pointer; }
.error { color: #c5221f; font-size: .85rem; margin-top: .8rem; }
.ok { color: #188038; font-size: .9rem; margin-top: .8rem; }
"""


def _page(title: str, inner: str, status: int = 200) -> HTMLResponse:
    body = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} - Zimbra MCP</title>
<style>{_STYLE}</style>
</head>
<body><div class="card">{inner}</div></body>
</html>"""
    return HTMLResponse(body, status_code=status, headers=_NO_STORE)


def _login_form(action: str, hidden: str, error: str = "", email: str = "", needs_code: bool = False) -> str:
    error_html = f'<p class="error">{html.escape(error)}</p>' if error else ""
    code_attrs = "required" if needs_code else ""
    return f"""
<h1>Sign in to Zimbra</h1>
<p class="sub">Your account is linked to this Open Web UI session. The password is
sent only to the Zimbra server and never to the model.</p>
<form method="post" action="{html.escape(action)}">
{hidden}
<label>Email<br><input name="email" type="email" required value="{html.escape(email)}"></label>
<label>Password<br><input name="password" type="password" required></label>
<label>2FA code (if your account requires it)<br>
<input name="code" type="text" inputmode="numeric" autocomplete="one-time-code"
 placeholder="123456" {code_attrs}></label>
<button type="submit">Sign in</button>
{error_html}
</form>"""


def _try_login(config: ZimbraConfig, email: str, password: str, code: str) -> ZimbraClient:
    """Authenticate to Zimbra from the login form; runs in a worker thread.

    Returns the authenticated client. Raises ZimbraTwoFactorRequiredError when
    the account needs a code, ZimbraAuthError on bad credentials, and
    ZimbraConnectionError when the server cannot be reached.
    """
    user_config = replace(config, user=email, password=password)
    client = ZimbraClient(user_config)
    client.authenticate(totp_code=code or None)
    return client


def register_login_routes(
    mcp: FastMCP,
    provider: ZimbraOAuthProvider,
    config: ZimbraConfig,
    registry: UserSessionRegistry,
) -> None:
    """Register the /login, /relogin and /health routes on the MCP server."""
    form_tokens: dict[str, float] = {}

    def _new_form_token() -> str:
        now = time.time()
        for token, expires_at in list(form_tokens.items()):
            if expires_at < now:
                del form_tokens[token]
        token = secrets.token_urlsafe(32)
        form_tokens[token] = now + _FORM_TOKEN_TTL
        return token

    def _check_form_token(token: str) -> bool:
        expires_at = form_tokens.pop(token, None)
        return expires_at is not None and expires_at >= time.time()

    async def _authenticate(email: str, password: str, code: str) -> ZimbraClient:
        return await anyio.to_thread.run_sync(_try_login, config, email, password, code)

    def _stored_password(password: str) -> str | None:
        return password if config.store_passwords else None

    @mcp.custom_route("/login", methods=["GET", "POST"])
    async def login(request: Request) -> Response:
        if request.method == "GET":
            tx = request.query_params.get("tx", "")
            transaction = provider.get_transaction(tx)
            if transaction is None:
                return _page("Sign-in expired", '<h1>Sign-in expired</h1><p class="error">This sign-in '
                            "link is no longer valid. Enable the tool again in Open Web UI to retry.</p>",
                            status=400)
            return _page(
                "Sign in",
                _login_form("/login", f'<input type="hidden" name="tx" value="{tx}">'
                                      f'<input type="hidden" name="csrf" value="{transaction.csrf}">'),
            )

        form = await request.form()
        tx = str(form.get("tx", ""))
        csrf = str(form.get("csrf", ""))
        email = str(form.get("email", "")).strip()
        password = str(form.get("password", ""))
        code = str(form.get("code", "")).strip()
        try:
            transaction = provider.consume_transaction(tx, csrf)
        except ValueError as e:
            return _page("Sign-in failed", f'<h1>Sign-in failed</h1><p class="error">{html.escape(str(e))}</p>',
                        status=400)
        hidden = (
            f'<input type="hidden" name="tx" value="{html.escape(tx)}">'
            f'<input type="hidden" name="csrf" value="{html.escape(csrf)}">'
        )
        if not email or not password:
            return _page("Sign in", _login_form("/login", hidden, "Email and password are required.", email))

        try:
            client = await _authenticate(email, password, code)
        except ZimbraTwoFactorRequiredError:
            return _page("Sign in", _login_form("/login", hidden, "Enter the current 6-digit code from "
                        "your authenticator app.", email, needs_code=True))
        except (ZimbraAuthError, ZimbraConnectionError) as e:
            return _page("Sign in", _login_form("/login", hidden, f"Zimbra sign-in failed: {e}", email))

        token = client.session_token or ""
        redirect_url = await provider.complete_login(
            transaction, email, _stored_password(password), token
        )
        return RedirectResponse(redirect_url, status_code=302, headers=_NO_STORE)

    @mcp.custom_route("/relogin", methods=["GET", "POST"])
    async def relogin(request: Request) -> Response:
        if request.method == "GET":
            token = _new_form_token()
            return _page(
                "Re-login",
                _login_form("/relogin", f'<input type="hidden" name="form_token" value="{token}">'),
            )

        form = await request.form()
        if not _check_form_token(str(form.get("form_token", ""))):
            return _page("Re-login failed", '<h1>Re-login failed</h1><p class="error">Form expired; '
                        'reload the page and try again.</p>')
        email = str(form.get("email", "")).strip()
        password = str(form.get("password", ""))
        code = str(form.get("code", "")).strip()
        if not email or not password:
            token = _new_form_token()
            return _page("Re-login", _login_form("/relogin", f'<input type="hidden" name="form_token" value="{token}">', "Email and password are required.", email))

        try:
            client = await _authenticate(email, password, code)
        except ZimbraTwoFactorRequiredError:
            token = _new_form_token()
            return _page("Re-login", _login_form("/relogin", f'<input type="hidden" name="form_token" value="{token}">', "Enter the current 6-digit code from "
                        "your authenticator app.", email, needs_code=True))
        except (ZimbraAuthError, ZimbraConnectionError) as e:
            token = _new_form_token()
            return _page("Re-login", _login_form("/relogin", f'<input type="hidden" name="form_token" value="{token}">', f"Zimbra sign-in failed: {e}", email))

        subject = email.lower()
        registry.save_login(subject, email, _stored_password(password), client.session_token or "")
        return _page(
            "Re-login",
            '<h1>Session updated</h1><p class="ok">Your Zimbra session is active again. '
            "You can retry in Open Web UI.</p>",
        )

    @mcp.custom_route("/health", methods=["GET"])
    async def health(request: Request) -> Response:
        return JSONResponse({"status": "ok"}, headers=_NO_STORE)
