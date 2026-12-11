"""OAuth 2.1 authorization server issuing tokens to Zimbra-authenticated users.

The provider hands the browser over to the Zimbra login page (see login.py);
once the user's Zimbra credentials are accepted, an authorization code binds
the OAuth client (Open Web UI) to that user's Zimbra account. Access tokens
are short-lived and kept in memory; refresh tokens and clients are persisted
encrypted so restarts do not sign everyone out.
"""

import secrets
import time
from dataclasses import dataclass

import anyio
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from zimbra_mcp.config import ZimbraConfig
from zimbra_mcp.state import StateStore
from zimbra_mcp.user_sessions import UserSessionRegistry

_TRANSACTION_TTL = 600
_CODE_TTL = 600


@dataclass
class LoginTransaction:
    """One pending browser handoff from /authorize to the Zimbra login page."""

    tx: str
    client_id: str
    params: AuthorizationParams
    csrf: str
    expires_at: float


class ZimbraOAuthProvider:
    """OAuth 2.1 provider whose login page authenticates against Zimbra."""

    def __init__(
        self,
        config: ZimbraConfig,
        state: StateStore,
        registry: UserSessionRegistry,
        access_token_ttl: int = 3600,
    ):
        self.config = config
        self.state = state
        self.registry = registry
        self.access_token_ttl = access_token_ttl
        self._codes: dict[str, AuthorizationCode] = {}
        self._access_tokens: dict[str, AccessToken] = {}
        self._transactions: dict[str, LoginTransaction] = {}

    @property
    def resource_url(self) -> str | None:
        """The RFC 8707 resource indicator this server advertises, if configured."""
        if not self.config.public_url:
            return None
        return f"{self.config.public_url}/mcp"

    # --- OAuth clients ---

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        info = self.state.get_client(client_id)
        if info is None:
            return None
        return OAuthClientInformationFull.model_validate(info)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        self.state.save_client(
            client_info.client_id or "",
            client_info.model_dump(mode="json"),
        )

    # --- Browser handoff to the Zimbra login page ---

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        self._sweep()
        tx = secrets.token_urlsafe(32)
        self._transactions[tx] = LoginTransaction(
            tx=tx,
            client_id=client.client_id or "",
            params=params,
            csrf=secrets.token_urlsafe(32),
            expires_at=time.time() + _TRANSACTION_TTL,
        )
        return f"{self.config.public_url}/login?tx={tx}"

    def get_transaction(self, tx: str) -> LoginTransaction | None:
        self._sweep()
        return self._transactions.get(tx)

    def consume_transaction(self, tx: str, csrf: str) -> LoginTransaction:
        """Return the transaction, or raise ValueError when it is unknown or expired."""
        transaction = self.get_transaction(tx)
        if transaction is None or not secrets.compare_digest(transaction.csrf, csrf):
            raise ValueError("Sign-in session expired or invalid; start again from Open Web UI.")
        return transaction

    def discard_transaction(self, tx: str) -> None:
        self._transactions.pop(tx, None)

    async def complete_login(
        self, transaction: LoginTransaction, email: str, password: str | None, token: str
    ) -> str:
        """Record a successful Zimbra login and return the redirect URL carrying the code."""
        subject = email.lower()
        self.registry.save_login(subject, email, password, token)
        code = secrets.token_urlsafe(32)
        self._codes[code] = AuthorizationCode(
            code=code,
            scopes=transaction.params.scopes or [],
            expires_at=time.time() + _CODE_TTL,
            client_id=transaction.client_id,
            code_challenge=transaction.params.code_challenge,
            redirect_uri=transaction.params.redirect_uri,
            redirect_uri_provided_explicitly=transaction.params.redirect_uri_provided_explicitly,
            resource=transaction.params.resource,
            subject=subject,
        )
        self.discard_transaction(transaction.tx)
        return construct_redirect_uri(
            str(transaction.params.redirect_uri), code=code, state=transaction.params.state
        )

    # --- Token endpoint ---

    async def load_authorization_code(self, client, authorization_code: str) -> AuthorizationCode | None:
        code = self._codes.get(authorization_code)
        if code is None or code.client_id != (client.client_id or ""):
            return None
        return code

    async def exchange_authorization_code(self, client, authorization_code: AuthorizationCode) -> OAuthToken:
        if not authorization_code.subject:
            raise TokenError(error="invalid_grant", error_description="authorization is not bound to a user")
        self._codes.pop(authorization_code.code, None)
        return self._issue_tokens(
            client.client_id or "",
            authorization_code.subject,
            authorization_code.scopes,
            authorization_code.resource,
        )

    async def load_refresh_token(self, client, refresh_token: str) -> RefreshToken | None:
        payload = self.state.load_refresh_token(refresh_token)
        if payload is None or payload["client_id"] != (client.client_id or ""):
            return None
        return RefreshToken.model_validate(payload)

    async def exchange_refresh_token(self, client, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        self.state.delete_refresh_token(refresh_token.token)
        return self._issue_tokens(
            client.client_id or "",
            refresh_token.subject or "",
            scopes or refresh_token.scopes,
            refresh_token.resource,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        self._sweep()
        return self._access_tokens.get(token)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if isinstance(token, AccessToken):
            self._access_tokens.pop(token.token, None)
            self.state.delete_refresh_tokens(token.client_id, token.subject or "")
            subject = token.subject
        else:
            self.state.delete_refresh_token(token.token)
            subject = token.subject
            stale = [
                key
                for key, value in self._access_tokens.items()
                if value.client_id == token.client_id and value.subject == subject
            ]
            for key in stale:
                self._access_tokens.pop(key, None)
        if subject:
            await anyio.to_thread.run_sync(self.registry.forget, subject)

    # --- Internals ---

    def _issue_tokens(self, client_id: str, subject: str, scopes: list[str], resource: str | None) -> OAuthToken:
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        expires_at = int(time.time()) + self.access_token_ttl
        resource = resource or self.resource_url
        self._access_tokens[access] = AccessToken(
            token=access,
            client_id=client_id,
            scopes=scopes,
            expires_at=expires_at,
            resource=resource,
            subject=subject,
        )
        self.state.save_refresh_token(
            refresh,
            client_id,
            subject,
            {
                "token": refresh,
                "client_id": client_id,
                "scopes": scopes,
                "expires_at": None,
                "resource": resource,
                "subject": subject,
            },
        )
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=self.access_token_ttl,
            scope=" ".join(scopes) if scopes else None,
            refresh_token=refresh,
        )

    def _sweep(self) -> None:
        now = time.time()
        self._codes = {code: value for code, value in self._codes.items() if value.expires_at > now}
        self._access_tokens = {
            token: value for token, value in self._access_tokens.items() if (value.expires_at or 0) > now
        }
        self._transactions = {
            tx: value for tx, value in self._transactions.items() if value.expires_at > now
        }
