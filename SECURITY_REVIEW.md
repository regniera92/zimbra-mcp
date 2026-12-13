# Security review: can zimbra-mcp be deployed securely for multiple users?

Date: 2026-12-13
Scope: working tree of branch `feat/multi-user-oauth` (commit `0d74fcf` plus uncommitted
changes to `server.py`, `Dockerfile`, `docker-compose.yml`, `README.md`, `.env.example`,
`tests/test_server.py`). Test suite: 539 tests, all passing.

## Method: three independent reviews, then confrontation

Three reviewers read the entire codebase independently, with no shared findings beforehand:

| Reviewer | Model | Role |
|----------|-------|------|
| Main session | Qwen4-35B-A3B | Full review + SDK/library verification + adjudication |
| Reviewer B | Qwen3.8-Flash-Next (high effort) | Independent review |
| Reviewer C | Qwen3.8-27B (high effort) | Independent review |

Every claim in this report was re-verified against the actual code before inclusion,
including the installed `mcp 1.30.0`, `python-zimbra 2.4`, `nh3 0.3.8` and `anyio 4.16.0`
sources under `.venv/`. Two claims were tested live against the interpreter (urllib redirect
semantics, `secrets.compare_digest` behavior); one finding was refuted that way (section 4).
Severity disagreements between reviewers were adjudicated explicitly (section 4).

## 1. Executive summary and verdict

**Verdict: NO - the tool is not safe to deploy for multiple users as-is.**

The per-user session plumbing is well built and verified: identity comes from the OAuth
token subject, every tool call resolves to the caller's own Zimbra client, no tool parameter
can address another user, PKCE/audience/redirect-pinning/revocation are genuinely enforced,
and dangerous operations default to off. Single-user stdio mode is reasonably hardened.

Multi-user mode has one broken trust boundary and several lifecycle gaps that compound it:

1. **CRITICAL**: dynamic client registration is open and the login page has no consent
   step, so anyone who can reach the server can run the OAuth flow against any victim and
   obtain a valid, user-bound token for their own client (S-01).
2. **HIGH**: refresh tokens never expire, so any token theft (including S-01) is a permanent
   backdoor (S-02).
3. **HIGH**: `/login` and `/relogin` are unauthenticated, unthrottled Zimbra credential
   endpoints with a 2FA password oracle (S-03).
4. **HIGH**: `download_attachment` can write to any directory on the server by default
   (S-04), which on a bare-metal deployment chains to full host and all-tenant compromise.
5. **MEDIUM-HIGH**: a contacts-tool cache leaks the first user's folder tree to every other
   user automatically (S-05).

With the must-fix list in section 6.1 and the operational controls in section 6.2, the
design becomes reasonable for a **trusted user base** (an organization's own Zimbra users
reaching it through Open Web UI behind a TLS proxy): each user's blast radius is then
bounded by their own Zimbra privileges, which is the correct trust model this codebase
implements. It remains **unsuitable for untrusted or public user bases** while S-01 and
S-03 stand, because those are authorization-server weaknesses no Zimbra-side control can
compensate for.

## 2. Architecture under review

- Single-user mode: stdio, one account from environment, shared by whoever connects the
  process (local desktop use; must not be exposed as a service).
- Multi-user mode (`ZIMBRA_MULTI_USER=true`): Streamable HTTP on `/mcp`; OAuth 2.1
  authorization server (MCP SDK endpoints + custom `ZimbraOAuthProvider`); browser login
  page (`/login`) collects Zimbra credentials and validates them via SOAP `AuthRequest`;
  tokens are bound to `subject` = the user's email; per-request client resolution through
  `UserSessionRegistry` and `PerUserClientProxy`; state in SQLite with Fernet-encrypted
  payloads; tools run in anyio worker threads via `ThreadedToolRegistrar`.

## 3. Findings

Severity: Critical / High / Medium-High / Medium / Low / Info. "Found by": Q4 = main
session, FN = Qwen3.8-Flash-Next, C = Qwen3.8-27B.

### S-01 CRITICAL - Open dynamic client registration + no consent step = mailbox takeover
Found by: C (independently), FN (as HIGH), Q4 (initially under-rated, escalated after
verification). Locations: `server.py:120` (`ClientRegistrationOptions(enabled=True)`),
`oauth_provider.py:85-95` (`authorize()` creates a transaction for any client),
`login.py:120-165` (login page shows no client identity, no consent), SDK
`mcp/server/auth/handlers/register.py` (unauthenticated registration, arbitrary
`redirect_uris`), SDK `mcp/shared/auth.py:44,102-111` (any `AnyUrl` accepted, validated
only against the client's own registered URIs).

The authorization server issues tokens bound to *whatever Zimbra account completes the
`/login` form for a client-initiated flow*, with no check that the user ever approved that
client. Verified chain, every link checked in the installed SDK:

1. Attacker registers a public client via unauthenticated `POST /register` with
   `redirect_uri=https://attacker.example.com/cb` and `token_endpoint_auth_method="none"`.
2. Attacker sends the victim `https://mcp.example.com/authorize?client_id=ATT&...&code_challenge=<attacker's>&redirect_uri=https://attacker.example.com/cb&state=...`.
3. The SDK validates the redirect URI against the attacker's own registration (passes),
   calls `authorize()`, and the browser lands on the server's *real* "Sign in to Zimbra"
   page - indistinguishable from the legitimate Open Web UI flow, which always looks
   exactly like this.
4. The victim types their real credentials. `complete_login` stores the victim's Zimbra
   session and 302s the code to the attacker's redirect URI. PKCE does not help: the
   attacker initiated the flow and holds the verifier.
5. The attacker exchanges the code and holds an access + refresh token with
   `subject=victim@corp`, then calls `POST /mcp` directly (no Open Web UI needed): the
   bearer middleware accepts it, `current_subject()` resolves to the victim, and every
   tool runs against the victim's mailbox.

Aggravators, verified: revoking the victim's own Open Web UI token does **not** delete the
attacker's refresh token (`revoke_token` deletes only that client's tokens,
`oauth_provider.py:172-188`), and because the attacker's refresh token never expires
(S-02), it works again as soon as the victim signs in and their stored session is
repopulated. The login page never shows which client is requesting access.

Fix (any one, ideally the first two):
- Disable open DCR (`ClientRegistrationOptions(enabled=False)`) and pre-register the
  Open Web UI client, or enforce a client allowlist in `register_client`/`get_client`.
- Add a consent step on `/login` showing the requesting `client_name`, with per-subject
  approval storage for known clients.
- Bind the login transaction to the browser (cookie) so the flow requires the victim's
  own browser session; rate-limit `/authorize`.

### S-02 HIGH - Refresh tokens never expire; persisted state never expires or is purged
Found by: all three. Locations: `oauth_provider.py:205-217` (`"expires_at": None`),
`state.py:19-31` (`created_at` written, never used; no sweeper), `crypto.py:30-35`
(Fernet `decrypt` without `max_age`). The SDK *supports* refresh expiry
(`handlers/token.py:209-216`) but the project never sets it.

Consequences: a stolen refresh token yields new access tokens forever, across restarts
(it is persisted), even after the user's browser session is gone; combined with S-01 this
is a permanent mailbox backdoor that survives the victim revoking their legitimate client.
A single exfiltration of `ZIMBRA_STATE_DIR` (DB + key together, e.g. via backup or volume
snapshot) yields permanent access for *every* user. Rotation exists but has no
stolen-token reuse detection.

Fix: issue refresh tokens with an explicit `expires_at` (e.g. 30 days, rotating absolute
deadline), enforce it, purge expired `refresh_tokens`/`user_sessions` rows periodically,
consider rotation-with-reuse-detection.

### S-03 HIGH - `/login` and `/relogin`: unauthenticated, unthrottled credential proxy, 2FA password oracle, lockout DoS
Found by: C (H1), FN (F6), Q4 (A-3, escalated). Locations: `login.py:120-203`,
`user_sessions.py:56-65`.

- No rate limiting, lockout or CAPTCHA anywhere; each POST is one Zimbra `AuthRequest`
  relayed from the *server's* IP (bypassing IP-based Zimbra protections and logging the
  MCP server as source). Password spraying against the whole user base through a trusted,
  real-looking Zimbra login page is free.
- **2FA oracle** (FN): `ZimbraTwoFactorRequiredError` renders "Enter the current 6-digit
  code..." while `ZimbraAuthError` renders "Zimbra sign-in failed" (`login.py:155-159`).
  The first message only appears when the password was *accepted*, so an attacker can
  validate passwords of 2FA-enabled accounts without any code.
- **Lockout DoS** (C): repeated wrong attempts against a victim's email trigger Zimbra's
  own account-lockout policy, locking the victim out.
- **Session replacement** (C): with a known password (reuse/phishing), an attacker can
  force `registry.save_login(victim, ...)`, which never terminates the previous Zimbra
  session (`save_login` has no `logout()`), so under session-limit policies the victim can
  be pushed out; sessions can also be pre-seeded for accounts that never used the service.

Fix: rate-limit `/login`, `/relogin`, `/register`, `/authorize` (code and/or proxy) per
source IP and per target email; make the 2FA-required and auth-failed wordings identical
after N failures; terminate the previous Zimbra session on every `save_login`; consider
putting `/relogin` behind Bearer auth (subject then comes from the token) or removing it
in favor of the OAuth `/login` flow.

### S-04 HIGH - `download_attachment` writes to arbitrary server directories by default
Found by: FN (F1, HIGH with container-containment analysis), C (M2), Q4 (A-2). Locations:
`emails.py:737-753` (when `ZIMBRA_DOWNLOAD_DIR` is unset, `save_path` is any existing
directory), `emails.py:866-877` (`"xb"`: no overwrite, but no quota), `config.py:96-97`
(optional in all modes), `docker-compose.yml` (never sets the variable; `.env.example:26`
has it commented out).

The filename is sanitized (basename, no traversal, no leading dot, control characters
replaced) and the size is capped, but *any new file* can be created anywhere the process
can write, with attacker-chosen content (an email attachment).

- Bare-metal / `uv run` deployment: the server runs as the operator, whose home contains
  the default state dir (`config.py:153-154`: `~/.local/share/zimbra-mcp` with `state.db`
  **and** `key`). Chain: any authenticated user (or a prompt-injected model) mails
  themselves an attachment, downloads it to an existing writable directory under a chosen
  name (e.g. `~/.ssh/authorized_keys`, `~/.config/systemd/user/x.service`) -> persistent
  code execution as the operator -> read the state key + DB -> decrypt every user's Zimbra
  session token and password -> every mailbox. Full multi-tenant compromise by any one
  tenant.
- Shipped Docker image: contained but not clean. `/app` and the venv are root-owned
  (`uv sync` runs before `USER zimbra`, `Dockerfile:12-17`), so the healthcheck
  `sitecustomize` chain is blocked by ownership; what remains is unbounded writes into
  `/data` (disk-fill DoS for the state volume), litter in the container home/`/tmp`, and
  full severity the moment the deployment deviates from the provided image.
- Even when `ZIMBRA_DOWNLOAD_DIR` *is* set, it is shared by all users: one global config
  (`server.py:133`), no per-user isolation, filenames act as an existence oracle
  (`name (1).ext` suffixes, FN F11), server absolute paths are returned to the model
  (`emails.py:770`), and files are never cleaned.

Fix: refuse to start multi-user without `ZIMBRA_DOWNLOAD_DIR` (validate in
`ZimbraConfig.__post_init__` or `build_multi_user_server`); write into a per-user
subdirectory named after the OAuth subject; add an aggregate size quota; suppress server
paths from tool results.

### S-05 MEDIUM-HIGH - Cross-tenant folder-tree leak via shared contacts cache
Found by: all three (C: HIGH, FN: MEDIUM, Q4: MEDIUM-HIGH; adjudicated MEDIUM-HIGH).
Locations: `tools/contacts.py:91-96` (`_folder_cache` registration-time closure), used at
`contacts.py:121,147,203,265`; `server.py:136` registers the contact tools exactly once
with the shared proxy.

`register_contact_tools` runs once per server, so `_folder_cache` is shared by all users:
the first user to call any contact tool has their folder ID-to-path tree cached forever
and via `PerUserClientProxy` -> that user's `get_folder("/")`, and every later user's
contact results get `folder_path` values resolved from *that first user's* tree. Zimbra
folder IDs are small integers that collide across mailboxes, so user B's contacts are
labeled with user A's folder names and paths (which can be sensitive: client names,
"Medical", "Acme - confidential"), and B's real structure is mislabeled. The leak is
automatic, persistent until restart, and untested (no multi-user contacts test exists).
Impact is metadata-only (no email content, no writes across users), hence MEDIUM-HIGH
rather than HIGH - but it violates the core isolation promise and must be fixed.

Fix: key the cache by `current_subject()`, or drop it (one `GetFolderRequest` per call is
cheap next to the leak). Every other tool resolves state per request through the proxy;
this is the only registration-time shared state found.

### S-06 MEDIUM - Host/Origin validation covers `/mcp` only; OAuth and login routes have CORS `*` and no frame protection
Found by: FN (F3, HIGH for localhost deployments), C (M6 framing), Q4 (A-10). Locations:
`server.py:124-128` (transport security enabled), SDK `streamable_http.py:450` (applied
only inside the streamable handler), SDK `auth/routes.py:57-63` (`allow_origins="*"` on
OAuth routes), `login.py:26,46-57` (only `Cache-Control: no-store`; no `X-Frame-Options`,
no CSP `frame-ancestors`).

`/authorize`, `/token`, `/register`, `/revoke`, `/.well-known/*`, `/login`, `/relogin`,
`/health` sit in the outer Starlette app without Host/Origin validation (README is honest
that protection is "/mcp" only). Consequences:

- On the shipped plain-HTTP localhost configuration (`docker-compose.yml:20` publishes
  `127.0.0.1:8000`), DNS rebinding makes a malicious web page same-origin with the real
  server: it can call `/register` (readable, CORS `*`) and - chained with S-01's open DCR
  - land the victim on the genuine login page in the rebound origin, where attacker script
  can read keystrokes. This upgrades S-01 from phishing link to drive-by on exactly the
  deployment the compose file ships.
- The login pages can be iframe-embedded (clickjacking), easing S-01 social engineering.
- Under a proper TLS reverse proxy with a real FQDN, rebinding is blocked by TLS; this
  finding is severity HIGH for plain-HTTP localhost/LAN deployments, MEDIUM otherwise.

Fix: validate Host/Origin on the custom and auth routes too (or require the reverse proxy
to enforce an allowlist for all paths); add `X-Frame-Options: DENY` and
`Content-Security-Policy: frame-ancestors 'none'` to `_page()`.

### S-07 MEDIUM - User passwords persisted by default; encryption key stored next to the ciphertext; user list in clear
Found by: FN (F4, HIGH), Q4 (A-4, MEDIUM), C (operational guidance). Adjudicated MEDIUM
(see section 4). Locations: `config.py:82,172` (`ZIMBRA_STORE_PASSWORDS` defaults
**true**), `user_sessions.py:58-61,128-132` (password stored encrypted, kept in process
memory indefinitely; `shutdown()` never clears `_sessions`), `crypto.py:48-56` (key written
to `ZIMBRA_STATE_DIR/key`, same directory/volume as `state.db`), `state.py:21-31` (subject
emails and client_ids in clear).

Anyone able to read the state volume (root, a backup, a volume snapshot, an image) holds
every user's raw Zimbra password - not just an expired session token - usable directly
against Zimbra from anywhere. The key is 0600 and protects against an ordinary local
reader, but key-and-ciphertext co-location means one backup leak is total. The plaintext
subject column leaks the user list even without the key.

Fix: default `store_passwords` to false in multi-user mode (silent re-auth is a
convenience; `/relogin` already covers the no-password case); encourage `ZIMBRA_STATE_KEY`
from a secret store with the key backed up separately from the DB; consider hashing or
encrypting the subject key column.

### S-08 MEDIUM - Unbounded calendar pagination, search limits and result sizes = cross-tenant DoS
Found by: FN (F8), C (M3, L9), Q4 (A-8). Locations: `client.py:602-619` (`search_calendar`
follows every result page, `while True`), `calendar.py:21-50` (arbitrary date range, no
maximum span), `client.py:233-259,773-796` (`limit` passed through uncapped),
`emails.py:443-444` (raw MIME payload uncapped), `client.py:889-899` (50 MB attachments x
40 concurrent downloads).

A manipulated or careless model can request a multi-decade calendar range: unbounded
Zimbra round-trips and an unbounded in-memory list, holding one of the process-wide 40
anyio worker threads (verified default) for up to the 30 s timeout each. A handful of
such calls starves tools - and the OAuth endpoints share the process - for every user.

Fix: cap the queryable period (e.g. 90 days to 1 year), cap total pages/appointments and
`limit` server-side, consider a per-user concurrency semaphore.

### S-09 MEDIUM - No request-body limit on `/login`/`/relogin`; unbounded DCR growth
Found by: C (M5), FN (F10), Q4 (A-10). Locations: `login.py:135,176` (unbounded
`request.form()`; the SDK's 4 MiB limit applies to `/mcp` and OAuth routes only),
`oauth_provider.py:77-81` (every registration persists a row), `user_sessions.py:47-54`
(no eviction of cached clients).

Unauthenticated memory-exhaustion primitive via huge form posts; unbounded growth of
`oauth_clients` rows and of in-memory client/session caches.

Fix: wrap the custom routes in `RequestBodyLimitMiddleware`; rate-limit `/register`;
evict idle clients/sessions.

### S-10 MEDIUM - `ZIMBRA_ALLOW_INSECURE_HTTP` applies to every user in multi-user mode without a guard
Found by: C (M8), Q4 (noted), FN (covered under TLS). Locations: `config.py:91-95`.

In multi-user mode all users' passwords and session tokens transit the SOAP endpoint;
with the flag on, that is plaintext for everyone. The public-URL check is good (non-local
HTTP rejected, `config.py:107-111`), but the insecure-HTTP flag has no multi-user guard
and no loud warning.

Fix: reject `allow_insecure_http=True` when `multi_user=True` (or refuse to start with a
loud error).

### S-11 MEDIUM - Encryption key creation race and weak default permissions
Found by: all three. Locations: `crypto.py:48-55` (key written with `write_bytes` at
umask - typically 0644 - then `chmod 0600`; concurrent first starts can overwrite each
other's key, silently orphaning it and making all stored sessions undecryptable - C's
point), `crypto.py:48` (state dir 0755), `state.py:45-48` (`state.db`/`-wal` created 0644).

The DB payloads are encrypted, but the directory listing, the plaintext subject column
(S-07) and any future plaintext artifact in the dir would be world-readable, and the key
has a brief world-readable window at creation.

Fix: `os.open(key_file, O_WRONLY|O_CREAT|O_EXCL, 0o600)` + `fchmod`; `state_dir.mkdir(mode=0o700)`;
`chmod 0600` on `state.db` after creation.

### S-12 LOW - `get_free_busy` queries arbitrary addresses
Found by: C (M4), Q4 (A-9), FN (listed). Location: `calendar.py:338-420`.

Zimbra decides what the account may query (internal free/busy is commonly visible domain-
wide), but the tool makes colleague-schedule enumeration trivial for a prompt-injected
model or a curious user. Server-side governed, but a real cross-user privacy surface.

Fix: restrict to the caller's own address, or gate behind an explicit opt-in flag; document.

### S-13 LOW - Zimbra search-query injection via `folder_id`
Found by: Q4 only (neither subagent flagged it). Location: `emails.py:355`
(`inid:"{fid}"` built by f-string from a model-supplied value).

Embedded quotes alter the Zimbra search grammar. The search is scoped to the caller's own
mailbox (Zimbra enforces grants server-side), so there is no cross-user impact; still,
reject or escape the value.

### S-14 LOW - Login pages leak internal details to unauthenticated visitors
Found by: C (L1), FN (F12). Locations: `client.py:145` (`ZimbraConnectionError` includes
the internal `ZIMBRA_URL`), `login.py:159,195` (rendered into the form; HTML-escaped, so
no XSS, but Zimbra fault text - account locked/disabled, server names - is displayed).

Fix: render a generic message, log the detail.

### S-15 LOW - Non-ASCII `csrf` forces 500 responses
Found by: C (M6), verified live by the main session. Locations:
`oauth_provider.py:101-106` (`secrets.compare_digest` raises `TypeError` on non-ASCII
str), `login.py:141-145` (only `ValueError` caught). Reachable by an attacker who first
obtains a valid `tx` (trivial with open DCR). Log noise / alerting confusion.

Fix: validate `tx`/`csrf` as ASCII before `compare_digest`, or catch `TypeError`.

### S-16 LOW - Operational traps: single-process state, unbounded registries, lock hygiene, WAL residue
Found by: all three (C L3, FN F13, Q4 A-8). Locations: `oauth_provider.py:58-60`
(in-memory codes/tokens/transactions), `server.py:152` (single `uvicorn.run`),
`user_sessions.py:43-44` (no eviction), `user_sessions.py:121-126` (`_persist_token`
mutates state without the class lock - benign today, GIL-atomic dict ops, but
inconsistent), SQLite never VACUUMs (deleted encrypted blobs persist in pages/WAL -
forensic residue only).

Running with `--workers > 1` or replicas silently breaks auth. Not remotely exploitable at
small scale; document and guard.

### S-17 LOW - Supply chain and image hygiene
Found by: C (L7), FN (F14), Q4. Locations: `Dockerfile:1` (`python:3.12-slim` not
digest-pinned), `Dockerfile:3` (`docker.io/astral/uv:latest` floating), `pyproject.toml:8`
(`mcp>=1.26` lower bound while the isolation guarantees verified here are against the
locked 1.30.0 - a lockfile-less install of an older 1.2x could regress them),
`docker-compose.yml:8-9` (the whole `.env`, including Open WebUI keys and unused
single-user `ZIMBRA_USER/PASSWORD`, is injected into the container).

Python dependencies themselves are pinned and hashed in `uv.lock` (good); `.env` is
gitignored and was never committed (verified `git log --all -- .env` empty; `.dockerignore`
excludes it).

Fix: pin base image and uv by digest/tag; raise the `mcp` lower bound to the verified
minor; pass only the needed variables to the container.

### S-18 INFO - Privacy and sanitizer details
Found by: C (L5, L6, L4), FN (F15), Q4.

- Quoted-reply HTML keeps external `http(s)` images (tracking pixels): forwarding a reply
  to a third party lets the original sender learn who replied and when
  (`emails.py:104-123`). `cid:` images are correctly dropped.
- nh3 passes `expression()` *values* inside allowed style properties through (C verified
  empirically); not exploitable in any modern mail-client engine.
- Scopes are decorative today: no scopes defined, `required_scopes` unset, one token
  grants everything; there is no read-only or no-send client tier (C L4, FN F10). Fine for
  now; the only controls are the global env flags.
- Attachment filename parsing does not percent-decode RFC 5987 `filename*` (cosmetic) and
  does not strip Unicode bidi controls (Q4; trojan-source filenames, low relevance
  server-side).
- If an operator ever raises logging to DEBUG, the MCP SDK logs full message bodies
  (email content included); keep INFO (AGENTS.md already states this).

## 4. Confrontation: disagreements, refutations, single-source findings

### Refuted

- **X-01 (C, M1): "SOAP client follows redirects; password and token can be forwarded to
  a third host."** C correctly noted the no-redirect handler exists only for attachments
  and that python-zimbra uses plain `urllib.request.urlopen`, but claimed urllib's default
  handler "follows 307/308 by resending the full request body". Tested live against the
  interpreter: CPython's `HTTPRedirectHandler.redirect_request` converts every followed
  POST redirect to GET **without data**, and 307/308 responses to a POST raise `HTTPError`
  (not followed). The password and the `authToken` travel in the JSON POST body
  (verified in `pythonzimbra/request.py:60-71`), so neither is ever forwarded to a redirect
  target. The README's redirect claim is attachment-specific but the underlying concern
  does not materialize. Downgraded to INFO: defense-in-depth note only (installing the
  no-redirect handler on the SOAP opener as well would still be reasonable hardening).

### Severity disagreements and adjudication

| Finding | Q4 | FN | C | Adjudicated | Reasoning |
|---------|----|----|---|-------------|-----------|
| Open DCR / login CSRF (S-01) | Medium | High | Critical | **Critical** | Chain verified link-by-link in the installed SDK; unauthenticated attacker + one interactive victim = full mailbox takeover; permanent via S-02; no Zimbra-side control compensates. Q4 under-rated it initially; FN/C converge. |
| Refresh tokens never expire (S-02) | Medium | High | High | **High** | Converts every theft scenario into permanent access; nothing expires on its own; interacts with S-01 to survive legitimate revocation. |
| Login endpoints (S-03) | Medium | Med-High | High | **High** | The 2FA oracle (FN) and lockout DoS (C) are unconditional; brute-force depends on Zimbra policy. Merged into one finding. |
| Attachment write (S-04) | Medium | High | Medium | **High** | FN's bare-metal chain (authorized_keys -> state dir -> all tenants) is severe and verified; C's quota/DoS angle kept; the shipped container contains it, so not Critical, but the default configuration is unsafe and the fix is a startup check. |
| Contacts cache (S-05) | Med-High | Medium | High | **Medium-High** | All three agree on the mechanism; impact is metadata-only (no content, no writes), likelihood is automatic and persistent. Must-fix regardless of label. |
| Password storage default (S-07) | Medium | High | Ops note | **Medium** | FN weighs the co-located key heavily; the adversary still needs host/volume read access, for whom tokens alone would mostly suffice. The marginal harm (passwords valid anywhere, forever) is real but the fix is a policy default change, hence Medium with a checklist entry. |

### Single-source findings kept after verification

- From FN: the 2FA password-oracle wording (merged into S-03); the DNS-rebinding
  escalation of S-01 on plain-HTTP localhost deployments (S-06); the download-dir
  existence oracle and container-containment analysis (S-04); `ZIMBRA_URL` leaking into
  login errors (S-14).
- From C: `save_login` not ending the previous session (merged into S-03); the key
  overwrite race on concurrent first starts (S-11); the non-ASCII csrf 500 (S-15, verified
  live); `ALLOW_INSECURE_HTTP` unguarded in multi-user (S-10); `expression()` passthrough
  and scope absence (S-18).
- From Q4 only: the `folder_id` search-query injection (S-13); Unicode bidi filenames and
  RFC 5987 decoding (S-18); the `.env`-on-host and DEBUG-logging operational notes (S-17,
  S-18); the single-user stdio "shared by whoever connects" caveat (section 2).

## 5. What the project does well (verified)

1. **Tenant isolation core is sound.** No tool accepts an identity parameter; the client is
   resolved per call from the OAuth token subject (`user_sessions.py:21-28,135-153`); the
   auth contextvar is verifiably propagated into worker threads (anyio copies the request
   context), so the tool shim cannot cross users; the SDK binds each MCP session to the
   credential that created it and rejects foreign credentials (`streamable_http_manager.py`).
   The only isolation defect found is S-05.
2. **OAuth enforcement is real, not decorative** (verified in the installed SDK): PKCE S256
   required and checked at `/token`; auth codes single-use with TTL and client binding;
   redirect URI validated at `/authorize` and pinned between `/authorize` and `/token`;
   refresh scopes cannot expand; RFC 8707 audience validation via
   `validate_token_resource=True`; access-token expiry enforced on every lookup.
3. **Revocation is a genuine logout**: deletes the user's refresh tokens, erases the
   encrypted Zimbra session, sends best-effort `EndSession` to Zimbra, evicts sibling
   access tokens - with tests for each branch. (Caveat: per-client, see S-01/S-02.)
4. **Credential hygiene**: passwords excluded from `repr()`; Fernet key excluded from
   `repr()`/logs; `zimbra_authenticate` deliberately not registered in multi-user mode so
   credentials never transit chat; the Zimbra token travels in the SOAP body / a REST
   cookie, never a URL; the attachment opener refuses redirects; CSRF uses
   `compare_digest`; `/relogin` form tokens are single-use.
5. **Safe-by-default dangerous operations**: send, hard delete and filter writes are off
   unless explicitly enabled, re-checked per call through the per-user config, with no
   bypass found; deletion defaults to Trash; filters can only move/tag/trash.
6. **Attachment hardening** (beyond S-04): dual size caps, timeout, sanitized basename
   with Windows-reserved handling, never-overwrite exclusive create, confinement check
   with `resolve()` + `relative_to` when the dir is set.
7. **HTML sanitization**: nh3 allowlist verified (scripts, event handlers, `javascript:`,
   `background-image` dropped; `rel="noopener noreferrer"` added; model-authored HTML gets
   no images).
8. **TLS policy**: plain-HTTP `ZIMBRA_URL` refused without explicit opt-in; non-localhost
   HTTP public URLs refused; python-zimbra uses the default verifying TLS context.
9. **Deployment basics**: non-root container user, frozen lockfile build, no secrets in
   the image, `.env` gitignored and never committed (verified), port published on
   `127.0.0.1` only by default with explicit TLS-proxy guidance, `/health` exposes nothing,
   logging stays at INFO and no secret appears in any URL.
10. **Tests target the security-relevant behaviour** (539 passing): CSRF, single-use codes,
    cross-client invisibility, subject binding, revocation-equals-logout,
    password-not-persisted-when-disabled, key file mode, encrypted-at-rest, transport
    security settings, gating of send/hard-delete/filters, filename/path sanitization.
    Gaps: no multi-user contacts-isolation test (S-05), no cross-client OAuth-flow test
    (S-01 class), no contextvar-through-toolshim integration test.
11. **Advisory governance**: `.release-readiness.yml` accepts three soupsieve advisories
    with sound, verified reasoning (CSS selectors never used; Python 3.11.5+ resolves the
    fixed line) and expiries.

## 6. Deployment checklist

### 6.1 Code fixes required before deploying for multiple users

1. **S-01**: disable/gate DCR (pre-register Open Web UI) and/or add a consent step showing
   the client identity; bind the login transaction to the browser.
2. **S-02**: refresh-token expiry + periodic purge of expired state; consider reuse
   detection.
3. **S-03**: rate-limit `/login`, `/relogin`, `/register`, `/authorize`; unify the 2FA /
   auth-failure wording; end the previous Zimbra session on `save_login`.
4. **S-04**: require `ZIMBRA_DOWNLOAD_DIR` in multi-user mode; per-user subdirectory;
   aggregate quota.
5. **S-05**: per-subject contacts folder cache (or remove it).
6. **S-06**: Host/Origin validation on all routes (or enforce at the proxy) and
   `frame-ancestors 'none'` / `X-Frame-Options: DENY` on the login pages.
7. **S-08**: cap calendar period/pages, search `limit`, and result sizes.
8. **S-09**: body-size limit on the login routes; registration rate limit.
9. **S-10**: reject `ZIMBRA_ALLOW_INSECURE_HTTP` in multi-user mode.
10. **S-11**: atomic 0600 key creation (`O_CREAT|O_EXCL`), state dir 0700, `state.db` 0600.
11. **S-07 policy decision**: flip `ZIMBRA_STORE_PASSWORDS` to false by default in
    multi-user mode, or make silent re-auth an explicit opt-in with the key managed
    out-of-band (`ZIMBRA_STATE_KEY` from a secret store).

### 6.2 Operational hardening required regardless of code fixes

- TLS-terminating reverse proxy in front; `ZIMBRA_PUBLIC_URL=https://...` in production;
  never publish `8000:8000` on a public interface (the compose default of `127.0.0.1`
  plus proxy is the right pattern).
- Rate-limit and monitor `/login`, `/relogin`, `/register` at the proxy; alert on repeated
  2FA-pending logins per account (spray indicator) and on revocation/relogin spikes.
- Run exactly one process/replica (in-memory OAuth state); document it.
- Treat `/data` (key + encrypted DB, containing every user's password when
  `ZIMBRA_STORE_PASSWORDS=true`) as a crown jewel: restrict the volume to uid 10001, back
  the key up separately from the DB, supply `ZIMBRA_STATE_KEY` from a secret store.
- Keep `ZIMBRA_ENABLE_SEND`, `ZIMBRA_ENABLE_HARD_DELETE`, `ZIMBRA_ENABLE_FILTERS` off
  unless a user group demonstrably needs them - they are global, so enablement is an
  all-tenants decision, and with send on, a prompt-injected model gains outbound email
  from every user's account.
- Set `ZIMBRA_ALLOWED_HOSTS`/`ZIMBRA_ALLOWED_ORIGINS` explicitly to the real values; keep
  `ZIMBRA_ACCESS_TOKEN_TTL` at the shortest tolerable value; keep `ZIMBRA_MAX_ATTACHMENT_MB`
  modest.
- Pin the base image and the uv build stage; keep the lockfile-driven build; drop unused
  single-user credentials from the compose `.env`.
- Monitor memory against the thread-pool x attachment-size and calendar-pagination worst
  cases until S-08 lands.
- Single-user stdio mode: fine for a local desktop; it shares one account by whoever
  connects and must not be exposed as a service.

## 7. Final verdict

**As-is: not deployable for multiple users.** The identity/plumbing core is well built and
verified, but S-01 breaks the authorization trust boundary (any reachable attacker can
turn one victim login into a permanent, user-bound token), S-02 makes every theft
permanent, S-03 turns the server into an unthrottled credential oracle, S-04 leaves a
default-configuration file-write path that chains to full host compromise outside the
container, and S-05 leaks user metadata across tenants automatically.

**Conditional GO after section 6.1 + 6.2**: for a trusted user base - an organization's own
Zimbra users connecting through Open Web UI behind a TLS reverse proxy - the design is
sound: each user's blast radius is bounded by their own Zimbra privileges, dangerous
operations are opt-in, and the verified OAuth enforcement (PKCE, audience, pinning,
rotation, full-logout revocation) is stronger than what many comparable projects ship.

**Not suitable for untrusted or public users** until at least S-01, S-02, S-03 and S-06
are fixed, because those are authorization-server weaknesses that no Zimbra-side control
can compensate for.

*This file is a review artifact, not part of the shipped package; committing it is at the
maintainer's discretion (see AGENTS.md).*