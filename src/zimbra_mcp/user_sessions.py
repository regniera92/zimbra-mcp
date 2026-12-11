"""Per-user Zimbra sessions and client resolution for multi-user mode."""

import functools
import threading
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token

from zimbra_mcp.client import ZimbraClient
from zimbra_mcp.config import ZimbraConfig
from zimbra_mcp.errors import (
    ZimbraAuthError,
    ZimbraReauthRequiredError,
    ZimbraTwoFactorRequiredError,
)
from zimbra_mcp.state import StateStore


def current_subject() -> str:
    """Return the Zimbra account (email) of the caller, from the OAuth access token."""
    token = get_access_token()
    if token is None or not token.subject:
        raise ZimbraReauthRequiredError(
            "No signed-in Zimbra session for this request; sign in through Open Web UI first."
        )
    return token.subject


class UserSessionRegistry:
    """Builds and caches one ZimbraClient per signed-in user.

    Sessions survive server restarts: the Zimbra token, and the password when
    ``ZIMBRA_STORE_PASSWORDS`` is set, are persisted encrypted in the state
    store, so a restarted server reuses the sessions instead of asking everyone
    to sign in again.
    """

    def __init__(self, config: ZimbraConfig, state: StateStore):
        self.config = config
        self.state = state
        self._clients: dict[str, ZimbraClient] = {}
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def client_for_subject(self, subject: str) -> ZimbraClient:
        """Return the caller's client, building it from the stored session on first use."""
        with self._lock:
            client = self._clients.get(subject)
            if client is None:
                client = self._build_client(subject)
                self._clients[subject] = client
            return client

    def save_login(self, subject: str, email: str, password: str | None, token: str) -> ZimbraClient:
        """Store a fresh Zimbra session after an interactive login and return its client."""
        session = {"email": email, "password": password, "token": token}
        with self._lock:
            self._sessions[subject] = session
            self.state.save_user_session(subject, self._persistable(session))
            self._clients.pop(subject, None)
            client = self._build_client(subject)
            self._clients[subject] = client
            return client

    def forget(self, subject: str) -> None:
        """Discard a user's Zimbra session: sign out server-side and erase stored data.

        Called on OAuth revocation (logout). Best effort: sends ``EndSession`` using the
        cached client's token, or the stored session's token when no client is cached
        (e.g. after a restart). The in-memory client and the encrypted stored session are
        removed either way; failures to reach Zimbra are ignored.
        """
        with self._lock:
            client = self._clients.pop(subject, None)
            session = self._sessions.pop(subject, None)
            if client is None and session is None:
                session = self.state.load_user_session(subject)
            self.state.delete_user_session(subject)
        if client is not None:
            client.logout()
        elif session is not None and session.get("token"):
            self._client_from_session(session).logout()

    def shutdown(self) -> None:
        with self._lock:
            for client in self._clients.values():
                client.disconnect()
            self._clients.clear()

    def relogin_message(self, detail: str) -> str:
        """Error text sent to the model: what happened and where the user must sign in again."""
        base = self.config.public_url or ""
        return (
            f"{detail} The user must sign in again at {base}/relogin "
            "(never ask for the password or a 2FA code in chat)."
        )

    def _build_client(self, subject: str) -> ZimbraClient:
        session = self._sessions.get(subject)
        if session is None:
            stored = self.state.load_user_session(subject)
            if stored is None:
                raise ZimbraReauthRequiredError(
                    self.relogin_message(f"No Zimbra session is stored for {subject}.")
                )
            session = stored
            self._sessions[subject] = session
        return self._client_from_session(session, on_token=lambda token: self._persist_token(subject, token))

    def _client_from_session(
        self, session: dict[str, Any], on_token: Callable[[str], None] | None = None
    ) -> ZimbraClient:
        user_config = replace(self.config, user=session["email"], password=session.get("password") or "")
        client = ZimbraClient(user_config, on_token=on_token)
        if session.get("token"):
            client.attach_token(session["token"])
        return client

    def _persist_token(self, subject: str, token: str) -> None:
        session = self._sessions.get(subject)
        if session is None:
            return
        session["token"] = token
        self.state.save_user_session(subject, self._persistable(session))

    def _persistable(self, session: dict[str, Any]) -> dict[str, Any]:
        """Strip the password when ZIMBRA_STORE_PASSWORDS is off."""
        if self.config.store_passwords:
            return dict(session)
        return {**session, "password": None}


class PerUserClientProxy:
    """Stands in for a ZimbraClient, resolving the caller's client per request.

    Tool closures capture this object; every attribute access resolves through
    the request's OAuth identity, and authentication failures are rewritten
    into a re-login instruction the model can act on.
    """

    def __init__(self, registry: UserSessionRegistry):
        self._registry = registry

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._client(), name)
        if callable(attr):
            return self._wrap(attr)
        return attr

    def _client(self) -> ZimbraClient:
        return self._registry.client_for_subject(current_subject())

    def _wrap(self, method):
        @functools.wraps(method)
        def wrapper(*args, **kwargs):
            try:
                return method(*args, **kwargs)
            except (ZimbraTwoFactorRequiredError, ZimbraAuthError) as e:
                raise ZimbraReauthRequiredError(
                    self._registry.relogin_message(f"Zimbra authentication failed ({e}).")
                ) from e

        return wrapper
