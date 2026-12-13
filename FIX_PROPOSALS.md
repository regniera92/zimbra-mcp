# Consolidated fix proposals for S-01..S-05

Companion to SECURITY_REVIEW.md. Date: 2026-12-13. Branch `feat/multi-user-oauth` @ 0d74fcf.

## Method

Three models were asked, independently and blind to each other, to propose fixes for the
five must-fix findings of the security review:

| Reviewer | Model | Proposal |
|----------|-------|----------|
| Q4 | Qwen4-35B-A3B (main session) | /tmp/opencode/zimbra-mcp-security/proposals-qwen4.md |
| FN | Qwen3.8-Flash-Next (high effort) | returned in session |
| C | Qwen3.8-27B (high effort) | returned in session |

The three proposals were then confronted: every design difference was adjudicated against
the code (including the installed SDK and, for the Open Web UI integration claims, the
`../openwebui` checkout), and the merged specification below records which idea won and
why. Claims by reviewers that did not survive verification are listed in section 6.

## Summary

| Finding | Merged fix | New env vars | Schema | Effort | PR |
|---------|-----------|--------------|--------|--------|----|
| S-01 Critical | Consent screen + per-subject approvals + optional redirect-URI allowlist on DCR | `ZIMBRA_OAUTH_REDIRECT_ALLOWLIST` | new `client_approvals` table | L | 5th |
| S-02 High | Sliding + absolute refresh-token expiry, throttled state purge | `ZIMBRA_REFRESH_TOKEN_TTL`, `ZIMBRA_REFRESH_TOKEN_MAX_AGE`, `ZIMBRA_USER_SESSION_TTL` | `refresh_tokens.expires_at` column (idempotent ALTER + backfill) | M | 3rd |
| S-03 High | IP + per-email rate limiting, unified 2FA/auth wording, previous-session logout | `ZIMBRA_RATE_LIMIT_PER_HOUR`, `ZIMBRA_MAX_LOGIN_ATTEMPTS_PER_HOUR`, `ZIMBRA_TRUSTED_PROXIES` | none | M | 4th |
| S-04 High | `ZIMBRA_DOWNLOAD_DIR` required in multi-user, per-user subdirs, quota, relative paths | `ZIMBRA_DOWNLOAD_QUOTA_MB` (dir becomes mandatory) | none | M | 2nd |
| S-05 Med-High | Delete the shared contacts folder cache | none | none | S | 1st |

PR order (FN and C agreed independently): S-05, S-04, S-02, S-03, S-01. S-03 lands before
S-01 because S-01's consent path reuses S-03's `end_previous_session` helper; both touch
`login.py`. One topic per PR per AGENTS.md.

---

## S-01 - open DCR + no consent = mailbox takeover

### Convergence

All three proposals chose the same core: a post-authentication **consent screen** on the
server's own page showing the requesting client's identity (`client_name` + full
`redirect_uri`), with **per-(subject, client) approvals** persisted in SQLite so each user
consents once per client. All three verified the enforcement points in the installed SDK:
`register_client` raising `RegistrationError` is converted to an RFC 7591 400 by the SDK's
registration handler, and the SDK exposes no allowlist hook of its own.

### Adjudicated differences

1. **DCR gating mechanism.** Q4 proposed a boolean `ZIMBRA_DCR_DISABLED`; FN proposed an
   optional fnmatch allowlist; C proposed a required redirect-URI allowlist with
   empty-by-default meaning "refuse all registrations". Merged: **one mechanism -
   `ZIMBRA_OAUTH_REDIRECT_ALLOWLIST` (fnmatch patterns), empty = unrestricted** (the
   documented Open Web UI first-run experience keeps working; the boolean is subsumed by
   "a pattern list that matches nothing"). C's fail-closed default was rejected as the
   default because it breaks the README's "click Register Client" onboarding, but an
   operator who sets the list gets exactly C's hard gate. Consent - not the allowlist - is
   the control that actually closes the chain in every configuration.
2. **The allowlist pattern for Open Web UI.** C guessed
   `http://localhost:8080/oauth/clients/mcp:*`. Verified against
   `../openwebui/backend/open_webui/utils/oauth.py:600-607`: OWUI registers
   `client_name='Open WebUI'` with `redirect_uris=[f'{WEBUI_URL}/oauth/clients/{client_id}/callback']`
   where `client_id` is random per MCP connection. Correct recommended compose value:
   `http://localhost:8080/oauth/clients/*/callback`. (Documented as "verify against your
   Open Web UI version".)
3. **Deny path.** FN redirects to the client with `error=access_denied&state=...`
   (RFC 6749 4.1.2.1); C renders a local "Access denied" page. Merged: **FN's redirect** -
   spec-compliant and Open Web UI shows its normal denial error. The redirect target is
   the client's registered (and, with the allowlist set, allowlisted) URI, so no open
   redirect is introduced.
4. **Where the authenticated-but-unconsented state lives.** FN extended `LoginTransaction`
   with the credential result; C added a separate `PendingConsent` store keyed by tx.
   Merged: **C's separate store** (no mutation of the transaction dataclass; swept with
   the same TTL as transactions).
5. **Browser-cookie binding of the transaction.** C included it, FN and Q4 rejected it as
   not stopping the chain (the attack runs in the victim's own browser). Merged: **out of
   scope** for this PR; it belongs with S-06 (transport security on login routes).
6. **Approvals vs revocation.** FN recommended keeping approvals across logout; merged
   rule: a full-logout **revocation** (`/revoke`, RFC 7009 - the explicit distrust control)
   deletes the `(client_id, subject)` approval row, while ordinary session expiry does not
   force re-consent.
7. **Upgrade purge.** C proposed deleting, at startup, clients whose redirect URIs fall
   outside a newly-set allowlist (killing attacker-registered clients from the open-DCR
   era along with their refresh tokens). Merged: **adopted, gated on the allowlist being
   non-empty, with loud WARNING logs** - the false-positive cost is low because OWUI
   re-registers automatically.

### Merged specification

**config.py**: `oauth_redirect_allowlist: list[str] = field(default_factory=list)` from
`_env_list("ZIMBRA_OAUTH_REDIRECT_ALLOWLIST")`; validate each entry is an http(s) URL
prefix or fnmatch pattern (reuse the `_validate_origins` style guard).

**oauth_provider.py**:

```python
from mcp.server.auth.provider import RegistrationError

@dataclass
class PendingConsent:
    client_id: str
    email: str
    password: str | None
    token: str
    expires_at: float

def _redirect_allowed(self, uri: str) -> bool:
    import fnmatch
    patterns = self.config.oauth_redirect_allowlist
    return (not patterns) or any(fnmatch.fnmatch(uri, p) for p in patterns)

async def register_client(self, client_info: OAuthClientInformationFull) -> None:
    uris = [str(uri) for uri in (client_info.redirect_uris or [])]
    if not uris or not all(self._redirect_allowed(uri) for uri in uris):
        raise RegistrationError(
            error="invalid_redirect_uri",
            error_description="redirect URI is not allowed by ZIMBRA_OAUTH_REDIRECT_ALLOWLIST",
        )
    self.state.save_client(client_info.client_id or "", client_info.model_dump(mode="json"))

def requires_consent(self, subject: str, client_id: str) -> bool:
    return self.state.get_client_approval(subject, client_id) is None

def set_pending(self, tx: str, consent: PendingConsent) -> None: ...
def pending_consent(self, tx: str) -> PendingConsent | None: ...   # sweeps
def clear_pending(self, tx: str) -> None: ...

async def deny_login(self, transaction: LoginTransaction) -> str:
    self.discard_transaction(transaction.tx)
    return construct_redirect_uri(str(transaction.params.redirect_uri),
                                  error="access_denied", state=transaction.params.state)
```

`revoke_token` additionally deletes the `(client_id, subject)` approval row.

**state.py**: additive table (upgrades existing DBs for free via `_SCHEMA`):

```sql
CREATE TABLE IF NOT EXISTS client_approvals (
    subject TEXT NOT NULL,
    client_id TEXT NOT NULL,
    approved_at REAL NOT NULL,
    PRIMARY KEY (subject, client_id)
);
```

with `save_client_approval`, `get_client_approval`, `delete_client_approval`, and
`list_clients()` (for the startup purge).

**login.py**:

- `GET /login`: render a banner with the client identity (`client_name` or client_id, and
  the redirect URI) - C's addition, adopted.
- `POST /login` after successful `_authenticate`: if approved -> existing `complete_login`
  path (via `anyio.to_thread.run_sync` per S-03); else `provider.set_pending(tx, ...)` and
  redirect to `/consent?tx=...`.
- New `/consent` route (GET/POST), same `_page()`/`_NO_STORE` treatment, CSRF checked with
  `compare_digest` on POST, tx+csrf carried as hidden fields; Allow -> store approval,
  `end_previous_session`, `complete_login`, redirect with code; Deny -> `deny_login`.
- The consent page must show, unambiguously: the client name, the exact redirect URI, and
  the account being signed in as.

**server.py** (`build_multi_user_server`): when the allowlist is non-empty, iterate
`state.list_clients()` and delete clients (and their refresh tokens) whose redirect URIs
are not allowlisted, logging each deletion.

**docker-compose.yml / README / .env.example**: document the variable; recommend
`ZIMBRA_OAUTH_REDIRECT_ALLOWLIST=http://localhost:8080/oauth/clients/*/callback` for the
shipped compose (verified pattern, see adjudication 2).

### Tests

- `test_register_client_accepts_allowlisted_uri` / `test_register_client_refuses_disallowed_uri`
  / `test_register_client_unrestricted_when_allowlist_empty` (RegistrationError raised / not).
- `test_login_page_shows_client_identity` (GET contains client_name + redirect URI).
- `test_first_login_shows_consent_page` (POST /login -> 302 /consent, no code issued, no
  approval stored).
- `test_consent_allow_issues_code_and_stores_approval`; second login skips consent.
- `test_consent_deny_redirects_with_access_denied` (state echoed; no session stored).
- `test_consent_wrong_csrf_refused` / `test_consent_pending_expires`.
- `test_startup_purges_non_allowlisted_clients` (client + its refresh tokens gone).
- `test_attacker_chain_is_blocked` (the cross-client OAuth-flow test the review noted as
  missing: register attacker client -> /authorize -> 400 when allowlisted out).
- `test_revocation_clears_client_approval`.

### Risks / compatibility

One extra Allow click per user per client (first login only); OWUI's automatic token
refresh never touches `/login`, so it is unaffected. A client without `client_name` shows
its client_id. Pending consents are in-memory: a restart mid-consent loses the transaction
(same as today's tx loss). Residual (accepted, documented): a user who blindly Allows a
malicious client is still fooled - consent is a decision aid; the allowlist is the hard
control.

Effort: L.

---

## S-02 - refresh tokens never expire; state never purged

### Convergence

All three: **sliding TTL (30 d) capped by an absolute maximum age (90 d)**, a plaintext
`expires_at` column on `refresh_tokens` (timestamps are not secret; `client_id`/`subject`
are already plaintext), and purging of expired rows. All three verified the SDK enforces
`expires_at` at exchange (`handlers/token.py:209-216`) and that a `RefreshToken` subclass
survives the handler round trip. Reuse detection was deferred to a phase-2 change by both
FN and C (C's tombstone sketch: `rotated_at` column, family invalidation +
`registry.forget` on reuse - kept as a follow-up).

### Adjudicated differences

1. **Enforcement point.** Q4 relied on the SDK's exchange-time check only; FN added a
   fail-closed guard inside `load_refresh_token` (expired or over-cap -> delete row,
   return None). Merged: **FN's guard** - defense at the provider, not delegated to the
   handler, and it makes expiry independent of SDK versions.
2. **Absolute-cap propagation.** FN carried `auth_time`; C carried an explicit
   `max_age_at` deadline. Merged: **C's `max_age_at`** (a stored deadline is simpler than
   recomputing `auth_time + ttl` at every rotation).
3. **Legacy-row migration.** FN rejected legacy tokens once (every user signs in again at
   upgrade); Q4/C backfilled `expires_at = created_at + ttl` with an idempotent
   `ALTER TABLE ... ADD COLUMN` under `try/except sqlite3.OperationalError`. Merged:
   **C's backfill** (grace period, no mass forced re-login; FN's load guard still protects
   runtime). Documented nuance: legacy payloads have no `max_age_at`, so a legacy token
   gets a fresh absolute window at its first rotation - acceptable, bounded by the TTL.
4. **Purge trigger.** Q4 proposed a background task in a lifespan - FN correctly pointed
   out the multi-user FastMCP's lifespan would run per MCP session; Q4 withdrew. Merged:
   **FN's throttled piggy-back on `_sweep()`** (already called on authorize / token
   lookup; purge at most hourly) **plus a startup purge** (C).
5. **user_sessions purge rule.** C's rule ("purge a session when its subject has no live
   refresh token") was **rejected**: it deletes the stored session of `/relogin`-only
   users, who legitimately have no refresh token but a fresh Zimbra session - a bug.
   Merged: **idle-based purge on the existing `updated_at` column** (Q4's SQL) plus
   **in-memory eviction** for purged subjects (FN's `purge_stale`).

### Merged specification

**config.py**: `refresh_token_ttl: int = 2592000`, `refresh_token_max_age: int = 7776000`,
`user_session_ttl: int = 7776000`; env `ZIMBRA_REFRESH_TOKEN_TTL`,
`ZIMBRA_REFRESH_TOKEN_MAX_AGE`, `ZIMBRA_USER_SESSION_TTL` (`_env_int`, > 0); validation
in `__post_init__`: `refresh_token_ttl <= refresh_token_max_age`.

**oauth_provider.py**:

```python
class ZimbraRefreshToken(RefreshToken):
    max_age_at: int | None = None

async def load_refresh_token(self, client, refresh_token: str) -> ZimbraRefreshToken | None:
    payload = self.state.load_refresh_token(refresh_token)
    if payload is None or payload["client_id"] != (client.client_id or ""):
        return None
    token = ZimbraRefreshToken.model_validate(payload)
    now = time.time()
    if token.expires_at is None or token.expires_at < now:
        self.state.delete_refresh_token(refresh_token)
        return None
    if token.max_age_at is not None and now > token.max_age_at:
        self.state.delete_refresh_token(refresh_token)
        return None
    return token
```

`_issue_tokens(..., refresh_expires_at: int, max_age_at: int)` writes both into the
payload and the new column. `exchange_authorization_code` issues
`refresh_expires_at = now + ttl`, `max_age_at = now + max_age`. `exchange_refresh_token`
computes `new_expires = min(now + ttl, max_age_at or now + max_age)` and refuses
(`TokenError invalid_grant`) when `new_expires <= now`, inheriting `max_age_at`.
`_sweep()` gains a throttled `self.state.purge_expired(now, self.config.user_session_ttl)`
(+ `self.registry.purge_stale(...)`), at most once per hour.

**state.py**: `ALTER TABLE refresh_tokens ADD COLUMN expires_at REAL` (idempotent) +
one-time `UPDATE refresh_tokens SET expires_at = created_at + ? WHERE expires_at IS NULL`
(TTL passed to the constructor from `build_multi_user_server`); index on `expires_at`;
`save_refresh_token(..., expires_at)`;

```python
def purge_expired(self, now: float, session_ttl: float) -> None:
    self._execute("DELETE FROM refresh_tokens WHERE expires_at IS NOT NULL AND expires_at < ?", (now,))
    self._execute("DELETE FROM user_sessions WHERE updated_at < ?", (now - session_ttl,))
```

**user_sessions.py**: `purge_stale(now, session_ttl)` evicts `_clients`/`_sessions` entries
idle beyond the TTL (timestamps recorded in `save_login`, `_build_client`, `_persist_token`).

### Tests

- `test_code_exchange_sets_refresh_expiry` (payload + column: now + ttl; `max_age_at` set).
- `test_rotation_slides_but_never_past_max_age` / `test_rotation_past_max_age_refused`.
- `test_expired_refresh_rejected_by_load_and_row_deleted`.
- `test_legacy_rows_are_backfilled_on_open` (old-schema DB reopened -> `expires_at = created_at + ttl`).
- `test_purge_expired_removes_dead_tokens_and_idle_sessions`.
- `test_sweep_purges_state_at_most_hourly`.
- `test_purge_stale_evicts_in_memory_sessions`.
- `test_ttl_exceeding_max_age_fails_config`.

### Risks / compatibility

Active OWUI users are unaffected until the 90-day cap, then one browser re-login (the
existing relogin flow handles it). Upgrade: legacy tokens get a one-time grace from their
creation date. Restart-safe: deadlines are persisted; the sweep throttle only delays
purging.

Effort: M.

---

## S-03 - unthrottled login endpoints, 2FA oracle, session replacement

### Convergence

All three: an **ASGI middleware** rate-limiting by client IP on the login-family routes, a
**per-target-email** limiter guarding the Zimbra calls themselves, **unified error wording**
for `ZimbraTwoFactorRequiredError` and `ZimbraAuthError`, generic connection-error messages
(details to the log - which also fixes S-14 in passing), and **ending the previous Zimbra
session** when a new one is stored.

### Adjudicated differences

1. **`/token` must NOT be IP-rate-limited.** FN included `/token` in the limited prefixes;
   C excluded it, correctly: the Open Web UI backend refreshes every user's access token
   from one server IP, and a per-IP cap there would break multi-user refresh. Merged:
   **C's path list** (`/login`, `/relogin`, `/register`, `/authorize` only) plus C's
   regression test.
2. **X-Forwarded-For trust.** FN used a global boolean flag; C used a trusted-peer model
   (loopback always trusted, `ZIMBRA_TRUSTED_PROXIES` extends it; XFF honored only from
   trusted peers). Merged: **C's model** - strictly safer (a direct attacker cannot spoof
   their IP by sending XFF when no proxy fronts the server).
3. **2FA oracle.** Q4 proposed identical wording only after N failures; FN and C showed
   that still leaks on attempts 1..N-1. Merged: **immediate unification** - one generic
   message for both exceptions; the 2FA field stays visible on the form (label reworded),
   so legitimate 2FA users resubmit with their code.
4. **Per-email limiter shape.** Q4's progressive backoff was dropped in favour of the
   simpler fixed-window counter (FN's `_AttemptTracker` / C's `SlidingWindowLimiter.hit()`
   with a `threading.Lock`); reset on successful authentication.
5. **Previous-session teardown placement.** Q4/FN inlined it in `save_login`; C extracted
   `registry.end_previous_session(subject)` called before `save_login` from both
   `complete_login` and `/relogin`, off the event loop via `anyio.to_thread.run_sync`.
   Merged: **C's helper** (single code path, reusable by S-01's consent flow) **plus FN's
   same-token guard** (skip EndSession when the new token equals the old one, so a re-login
   cannot kill the session it just installed).
6. **Testability.** C's `attach_rate_limits(app, config)` helper (applied in
   `run_multi_user`) lets tests wrap the app identically - adopted over FN's inline
   wrapping.

### Merged specification

**login.py**: `SlidingWindowLimiter` (thread-safe, sliding window, bounded dict with
reset-on-overflow), `_client_ip(request, trusted_proxies)`, `RateLimitMiddleware`
(HTML 429 page for `/login`/`/relogin`, JSON 429 for `/register`/`/authorize`),
`attach_rate_limits(app, config)`; per-email limiter closure in both POST handlers
(checked after CSRF/form-token validation, before `_authenticate`; 429 page on exceed;
reset on success); unified:

```python
_SIGNIN_FAILED = ("Zimbra sign-in failed. Check your credentials; if your account uses "
                  "two-factor authentication, enter the current 6-digit code and try again.")
```

`ZimbraConnectionError` -> "Could not reach the Zimbra server. Try again later." with the
detail logged at WARNING; auth failures logged at INFO (email yes, password never).

**user_sessions.py**:

```python
def end_previous_session(self, subject: str, new_token: str = "") -> None:
    with self._lock:
        session = self._sessions.get(subject)
        token = session.get("token") if session else None
        if token is None:
            stored = self.state.load_user_session(subject)
            token = (stored or {}).get("token") if stored else None
    if not token or token == new_token:
        return
    client = ZimbraClient(replace(self.config, user=subject, password=""))
    client.attach_token(token)
    client.logout()
```

called via `anyio.to_thread.run_sync` from `oauth_provider.complete_login` (before
`save_login`) and from `POST /relogin`.

**server.py**: `run_multi_user` -> `app = server.streamable_http_app();
attach_rate_limits(app, config); uvicorn.run(app, ...)`.

**config.py**: `rate_limit_per_hour: int = 60`, `max_login_attempts_per_hour: int = 10`,
`trusted_proxies: list[str]` from `_env_list("ZIMBRA_TRUSTED_PROXIES")` (exact IPs; loopback
always trusted).

### Tests

- `test_login_ip_rate_limited` / `test_register_and_authorize_rate_limited` (429 beyond cap).
- `test_token_endpoint_is_not_rate_limited` (C's OWUI guard test).
- `test_client_ip_honors_xff_from_trusted_peer_only` (synthetic ASGI scopes).
- `test_email_rate_limit_bounds_spray` (per-email cap; other emails unaffected).
- `test_successful_login_resets_email_counter`.
- `test_two_factor_and_bad_password_render_identical_message` (byte-identical error text).
- `test_connection_error_details_not_rendered`.
- `test_end_previous_session_logs_out_old_token` / `test_end_previous_session_skips_same_token`
  / `test_end_previous_session_noop_without_stored_session` (via complete_login and /relogin).

### Risks / compatibility

In-memory limiters reset on restart and are per-process (the server is single-process per
S-16); the README's proxy section keeps edge rate limiting as the primary control. A NATed
office shares one IP - the 60/hour IP budget is generous because real logins are rare, and
the per-email cap is the substantive guard. The unified wording slightly changes the 2FA
UX (no dedicated "enter your code" page); documented.

Effort: M.

---

## S-04 - attachment write confinement

### Convergence

All three: **refuse to start multi-user without `ZIMBRA_DOWNLOAD_DIR`** (fail-fast in
`ZimbraConfig.__post_init__`; all three independently rejected a silent default - FN's
reasoning is the strongest: a default would mix untrusted attachment bytes onto the
state-volume class and hide misconfiguration), **per-user subdirectories** named after the
OAuth subject, a **per-user aggregate quota**, and **no server absolute paths in tool
results**. Single-user stdio behaviour is preserved byte-for-byte in all three designs.

### Adjudicated differences

1. **Subject resolution.** Q4 proposed a `subject` property on `PerUserClientProxy`; FN
   and C import `current_subject()` directly in `tools/emails.py` (verified: no import
   cycle - `user_sessions` does not import `tools`). Merged: **FN/C's direct import**,
   branched on `client.config.multi_user` (the proxy's `replace()`-built config preserves
   `multi_user=True`).
2. **Directory name sanitisation.** FN reused `_safe_filename`; C added a dedicated
   `_safe_subject_dir` regex (`[^A-Za-z0-9._-]` -> `_`). Merged: **C's dedicated helper**
   (filename semantics like dot-stripping are the wrong fit for directory names).
3. **Result shape.** C returned no path at all (`saved_in` only); FN/Q4 returned the path
   relative to the download root. Merged: **relative path** - admins need to locate files;
   a root-relative path leaks no server layout. C's stricter variant noted as an option.
4. **Error strings.** FN noted the refusal/error messages must not interpolate the
   absolute root in multi-user mode either (not just the success result). Adopted.
5. **Quota default.** 500 (Q4) / 512 (FN) / 1024 MB (C). Merged: **512 MB**, env
   `ZIMBRA_DOWNLOAD_QUOTA_MB`. Check-then-write TOCTOU is benign (overshoot bounded by one
   attachment; per-file caps still apply).
6. **Compose.** C was the only one to update the shipped `docker-compose.yml` - required,
   since the variable becomes mandatory: `ZIMBRA_DOWNLOAD_DIR: /downloads` on a **separate
   volume** (deliberately not `/data`, so user content never sits next to the state key).

### Merged specification

**config.py**: in the `multi_user` block of `__post_init__`:

```python
if self.download_dir is None:
    raise ValueError(
        "ZIMBRA_DOWNLOAD_DIR is required in multi-user mode: attachments must be "
        "confined to a dedicated directory."
    )
```

plus `download_quota_mb: int = 512` from `_env_int("ZIMBRA_DOWNLOAD_QUOTA_MB", 512)` and a
`download_quota_bytes` property.

**tools/emails.py** (`download_attachment`):

```python
root = client.config.download_dir
if root is None:
    ... existing single-user branch unchanged ...
else:
    if client.config.multi_user:
        user_root = root / _safe_subject_dir(current_subject())
        user_root.mkdir(parents=True, exist_ok=True)
        os.chmod(user_root, 0o700)
    else:
        user_root = root
    save_dir = _resolve_inside(user_root, save_path)
    if save_dir is None:
        return {"success": False, "error": "save_path must stay inside your download directory"}
```

quota check (`_dir_size(user_root) + len(content) > config.download_quota_bytes` -> refuse)
before `_write_new_file`; multi-user results carry `"path": str(file_path.relative_to(root))`;
docstring documents both modes. Helpers `_safe_subject_dir`, `_dir_size` (rglob + stat).

**docker-compose.yml**: `ZIMBRA_DOWNLOAD_DIR: /downloads` environment + `zimbra-mcp-downloads`
volume. README + .env.example updated (required-in-multi-user, quota, upgrade note).

### Tests

- `test_multi_user_config_requires_download_dir` / `test_single_user_download_dir_optional`.
- `test_multi_user_writes_into_per_user_subdir` (auth context set; file under
  `root/<safe-subject>/`; result path relative, no absolute prefix).
- `test_multi_user_two_users_are_isolated` (same filename -> two user dirs, no `(1)` suffix).
- `test_multi_user_save_path_escape_refused` (`../other` -> error, nothing written outside).
- `test_multi_user_quota_enforced`.
- `test_multi_user_result_never_contains_absolute_path` (`str(tmp_path)` not in result).
- `test_single_user_arbitrary_save_path_unchanged` (regression guard).

### Risks / compatibility

Breaking for multi-user deployments that never set the variable: they fail to start with an
explicit message (intended; compose fixed in the same PR; README upgrade note). The model
may pass absolute `save_path` out of habit - it now resolves inside the user dir or is
refused with a clear error. Files are still never cleaned (pre-existing); per-user dirs make
a future cleanup policy trivial.

Effort: M.

---

## S-05 - cross-tenant folder-tree leak in the contacts cache

### Convergence and adjudication

Q4 and FN proposed **deleting the cache**; C proposed keeping it keyed per subject with a
bounded dict and a `"single-user"` fallback key. Merged: **delete it** (2-of-3 plus the
simpler-safe argument). Rationale (FN, endorsed): per-subject keying keeps the bug class
alive in every future refactor (a miss in the key is a leak again), never invalidates
(stale paths after folder renames - a latent single-user bug too), and grows with the user
count; the saved work is exactly one `GetFolderRequest("/")` per contact call, negligible
next to the search the tool already ran. C's design is documented as the fallback if SOAP
load ever becomes a measured problem (then: key by `current_subject()`, TTL/LRU bound).

### Merged specification

**tools/contacts.py**: remove `_folder_cache` and the emptiness check;

```python
def _get_folder_lookup() -> dict[str, str]:
    return _build_folder_lookup(client)
```

All four call sites unchanged; every call resolves through `PerUserClientProxy` to the
caller's own tree in multi-user, and to the single client in stdio mode. No new imports,
no schema, no env vars.

### Tests

- `test_folder_lookup_rebuilt_on_every_call` (mock `get_folder` returning tree A then B;
  two calls -> `get_folder` called twice, paths follow B).
- `test_multi_user_proxy_isolates_folder_trees` (C's integration test, the regression test
  for S-05: two subjects via `auth_context_var` + registry double, each sees its own tree).
- Existing contacts tests keep passing unchanged.

### Risks / compatibility

One extra SOAP call per contact tool invocation; `folder_path` becomes correct for every
user (it was wrong for all but the first); `get_folder` failure now fails the call instead
of silently serving a stale cache (an availability improvement, not a regression).

Effort: S.

---

## Consolidated environment variables

| Variable | Default | Scope | Finding |
|----------|---------|-------|---------|
| `ZIMBRA_OAUTH_REDIRECT_ALLOWLIST` | empty (= unrestricted); fnmatch patterns | multi-user | S-01 |
| `ZIMBRA_REFRESH_TOKEN_TTL` | 2592000 (30 d) | multi-user | S-02 |
| `ZIMBRA_REFRESH_TOKEN_MAX_AGE` | 7776000 (90 d), must be >= TTL | multi-user | S-02 |
| `ZIMBRA_USER_SESSION_TTL` | 7776000 (90 d idle) | multi-user | S-02 |
| `ZIMBRA_RATE_LIMIT_PER_HOUR` | 60 (per IP, login-family routes) | multi-user | S-03 |
| `ZIMBRA_MAX_LOGIN_ATTEMPTS_PER_HOUR` | 10 (per target email) | multi-user | S-03 |
| `ZIMBRA_TRUSTED_PROXIES` | empty (loopback always trusted) | multi-user | S-03 |
| `ZIMBRA_DOWNLOAD_QUOTA_MB` | 512 (per user) | multi-user | S-04 |
| `ZIMBRA_DOWNLOAD_DIR` | unchanged default, **required in multi-user** | both | S-04 |

All documented in README.md and .env.example (AGENTS.md rule).

## Consolidated schema changes

1. New table `client_approvals` (S-01) - additive `CREATE TABLE IF NOT EXISTS` in `_SCHEMA`;
   existing databases upgrade automatically.
2. `refresh_tokens.expires_at REAL` (S-02) - idempotent `ALTER TABLE ... ADD COLUMN` under
   `try/except sqlite3.OperationalError`, plus a one-time backfill
   `UPDATE ... SET expires_at = created_at + ttl WHERE expires_at IS NULL`, plus an index.

## Deliberately out of scope (belongs to other findings)

Host/Origin validation on OAuth/login routes and `frame-ancestors 'none'` (S-06);
request-body limits on the login routes (S-09); the `ZIMBRA_ALLOW_INSECURE_HTTP`
multi-user guard (S-10); atomic 0600 key creation (S-11); the `ZIMBRA_STORE_PASSWORDS`
default flip (S-07); calendar/search caps (S-08). The consent page inherits S-06's frame
protection for free once that lands. Refresh-token reuse detection is a phase-2 enhancement
to S-02 (C's tombstone design is the sketch).

## Attribution of notable ideas

- **Q4**: DCR kill-switch concept (subsumed by the allowlist); SQL idle-purge on
  `updated_at`; relative-path result; S-05 cache removal (joint with FN); the initial
  under-rating of S-01 corrected by the review confrontation.
- **FN**: consent as the security boundary with DCR staying usable; fnmatch allowlist;
  client banner on the login page; `RegistrationError` enforcement point; expiry guard in
  `load_refresh_token`; piggy-backed throttled purge (and the lifespan-per-session catch
  that killed Q4's background-task design); same-token logout skip; error-string path
  leak; container-containment analysis motivating fail-closed.
- **C**: redirect-URI allowlist as structural layer with startup purge of legacy clients;
  the `/token` rate-limit exclusion (breaking FN's variant); trusted-peer XFF model;
  `end_previous_session` helper reused by the consent path; idempotent ALTER + backfill
  migration; separate `/downloads` volume in compose; the per-subject isolation regression
  test; docstring updates. Rejected contributions: session-purge rule based on live refresh
  tokens (breaks relogin-only users), `/token` in the rate-limited prefixes (in FN's
  variant), the guessed OWUI redirect pattern (corrected against source), cookie binding
  (deferred to S-06), local deny page (replaced by RFC redirect).

*This file is a planning artifact; committing it is at the maintainer's discretion.*