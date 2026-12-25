# quack-oauth — API reference

> Complete function, SECRET, and setting reference.

**DuckDB version:** v1.5.6 or v2.0
**Extension target:** `quack_oauth`

The same per-function metadata (description, parameters, examples) is
also queryable inside DuckDB itself:

```sql
SELECT function_name, description, parameters, examples, function_type
FROM duckdb_functions()
WHERE function_name LIKE 'quack_oauth%';
```

---

## Contents

- [Quick reference](#quick-reference)
- [Scalar functions](#scalar-functions)
  - [`quack_oauth_check_token`](#quack_oauth_check_token)
  - [`quack_oauth_check_authorization`](#quack_oauth_check_authorization)
  - [`quack_oauth_authorize_sql`](#quack_oauth_authorize_sql)
  - [`quack_oauth_acquire`](#quack_oauth_acquire)
  - [`quack_oauth_login`](#quack_oauth_login)
  - [`quack_oauth_refresh`](#quack_oauth_refresh)
  - [`quack_oauth_logout`](#quack_oauth_logout)
  - [`quack_oauth_device_login`](#quack_oauth_device_login)
- [Table functions](#table-functions)
  - [`quack_oauth_diagnose`](#quack_oauth_diagnose)
  - [`quack_oauth_audit_log`](#quack_oauth_audit_log)
- [SECRET types](#secret-types)
  - [`quack_oauth_server`](#secret-type-quack_oauth_server)
  - [`quack_oauth`](#secret-type-quack_oauth)
- [Settings](#settings)
- [Validation modes](#validation-modes)
- [Provider presets](#provider-presets)
- [Authorization policy](#authorization-policy)

---

## Quick reference

| Function | Kind | Purpose |
|----------|------|---------|
| `quack_oauth_check_token(token)` | scalar | Validate a bearer token via JWKS / introspection / tokeninfo |
| `quack_oauth_check_token(session_id, auth_string, ignored_psk)` | scalar | quack callback shape — validates + caches Principal by session |
| `quack_oauth_check_authorization(session_id, query_string)` | scalar | Action-aware policy check against the cached Principal |
| `quack_oauth_authorize_sql(token, query_string)` | scalar | Stateless one-shot AuthN + SQL AST AuthZ returning a structured decision |
| `quack_oauth_acquire(secret_name)` | scalar | One-stop client orchestrator; returns valid access token for `ATTACH` |
| `quack_oauth_login(secret_name)` | scalar | RFC 6749 §4.4 `client_credentials` grant |
| `quack_oauth_refresh(secret_name)` | scalar | RFC 6749 §6 `refresh_token` grant |
| `quack_oauth_logout(secret_name)` | scalar | Clears cached tokens from a client SECRET |
| `quack_oauth_device_login(secret_name)` | scalar | RFC 8628 device authorization flow |
| `quack_oauth_diagnose()` | table | Health snapshot: extension config, caches, audit-ring summary |
| `quack_oauth_audit_log()` | table | Last N auth decisions as typed rows (token redacted) |


---

## Scalar functions

### `quack_oauth_check_token`

Two overloads share this name.

#### `quack_oauth_check_token(token VARCHAR) → BOOLEAN`

| Parameter | Type    | Description |
|-----------|---------|-------------|
| `token`   | VARCHAR | The bearer access token (JWT or opaque, per validation mode). A case-insensitive `Bearer` prefix followed by whitespace (space `' '`, tab `'\t'`, carriage return `'\r'`, newline `'\n'`) is stripped automatically before validation (note: `Bearer: <token>` with a colon is not accepted). |


Validates the token against the active `quack_oauth_server` SECRET
(selected by `quack_oauth_server_secret_name`). The global setting
`quack_oauth_validation_mode` (or first-class provider preset via
`quack_oauth_provider`) picks the path:

- `jwks` — verify the JWT signature against the JWKS endpoint with
  per-`kid` cache + rate-limited refresh + clock-skew tolerance.
- `introspect` — RFC 7662 POST to `introspection_endpoint` using
  `introspect_client_id` / `introspect_client_secret` (Basic auth).
  Positive decisions cached up to `min(quack_oauth_introspect_cache_s,
  token_exp − now)`. Negative decisions are NOT cached (revocation-safe).
- `tokeninfo` — Google-style opaque-token endpoint; no Basic auth,
  numbers-as-strings tolerated.
- `github_check` — GitHub App token validation via
  `POST /applications/{client_id}/token`.


Returns `true` if the token is valid, or `false` on any token rejection. Once the
active server SECRET and listener configuration are valid, token validation
failures (expired, invalid signature, unknown kid, jwks throttled) return `false`.
At the SQL scalar interface, callers see an undifferentiated `false` across
all token rejections. The underlying reason is disambiguated in `quack_oauth_audit_log()`
(e.g. `jwks_throttled`, `invalid_signature`, `expired`) and logged to the DuckDB logger
at `WARNING` level. Setup and environment errors (e.g. missing `quack_oauth_server_secret_name`,
unrecognized secret, or plaintext guard violation without `quack_oauth_trust_plaintext`)
throw standard DuckDB exceptions.

A check that needs a request takes at most 20 s, with one repeat after a broken connection, a 5xx or a 429. Two
outcomes say nothing about the token and are errors, not `false`: the query was interrupted (Ctrl-C,
`max_execution_time`), and `enable_external_access` is `false` although a request is needed
(`Permission Error: quack_oauth: <host> cannot be reached: enable_external_access is false in this session`). The
native `AuthenticateQuackOauthSession` throws them, too, and then the session has no principal.

```sql
SELECT quack_oauth_check_token('eyJhbGciOiJSUzI1NiIs...');
```

##### Failure triage recipe

When `quack_oauth_check_token` returns `false`, run this two-query triage recipe to identify why the token was rejected and verify system health:

```sql
-- Query 1: Inspect the most recent token failure and rejection reason
SELECT timestamp_unix_s, event_type, reason, kid, token_hash, subject
FROM quack_oauth_audit_log()
ORDER BY timestamp_unix_s DESC
LIMIT 1;

-- Query 2: Verify provider status, secret readiness, and cache health
SELECT * FROM quack_oauth_diagnose();
```

> [!NOTE]
> **Audit ring capacity caveat**: In-memory `quack_oauth_audit_log()` stores a fixed ring buffer of the last 64 events. Under high request concurrency, failure entries may be rapidly evicted from the ring. Run Query 1 immediately upon failure, or configure persistent auditing via the `audit_table` secret parameter on the server SECRET.

#### `quack_oauth_check_token(session_id VARCHAR, auth_string VARCHAR, token VARCHAR) → BOOLEAN`

This legacy SQL callback **fails closed**: it returns false without validating
or caching a principal. Its arguments do not prove session ownership. NULL
arguments may yield NULL under DuckDB's default null handling, also a denial.

Use the one-argument function for ordinary SQL token validation. It never creates
or replaces a session principal. Native hosts must use
`AuthenticateQuackOauthSession(ClientContext &, session_id, token)` on the
connection that will own the session. See [the migration contract](docs/SESSION_ISOLATION.md).
Existing quack SQL callback wiring cannot authenticate sessions with this version;
it requires a native integration update.


---

### `quack_oauth_check_authorization`

`quack_oauth_check_authorization(session_id VARCHAR, query_string VARCHAR) → BOOLEAN`

| Parameter      | Type    | Description |
|----------------|---------|-------------|
| `session_id`   | VARCHAR | Must match the session bound by the native host to the current connection. |
| `query_string` | VARCHAR | The SQL about to be executed. Used to detect the action. |

Two-stage authorization in two steps:

1. **Action detection** — strips leading whitespace and `--` /
   `/* */` comments, then classifies:
   - `ATTACH …` → `Attach`
   - `COPY … TO …` → `CopyTo`
   - `COPY … FROM …` → `CopyFrom`
   - `PRAGMA quack_serve` / `quack_stop` / `quack_restart` → `ServeAdmin`
   - anything else → `Scan`
2. **Policy evaluation** against the Principal cached for `session_id`:
   - If the active `quack_oauth_server` SECRET has `policy_table` set →
     run `SELECT priority, subject, any_scope, actions, allow FROM <table> ORDER BY priority`
     against the active database and evaluate the rules first-match-wins.
     **Fail-closed**: if the query fails (missing table, wrong schema,
     unknown action name), returns `false`.
   - Otherwise → apply the default policy (R-S-8):
     - `quack:read` → `Attach`, `Scan` allowed.
     - `quack:write` → also `CopyTo`, `CopyFrom` (implies read).
     - `ServeAdmin` → always denied (no scope grants it).

Returns `false` for unknown `session_id`.

```sql
SELECT quack_oauth_check_authorization('sess-42', 'SELECT * FROM t');           -- Scan
SELECT quack_oauth_check_authorization('sess-42', 'COPY t TO ''out.csv''');     -- CopyTo
SELECT quack_oauth_check_authorization('sess-42', 'ATTACH ''quack:rs'' AS r');  -- Attach
```

---

### `quack_oauth_authorize_sql`

`quack_oauth_authorize_sql(token VARCHAR, query_string VARCHAR) → STRUCT(allowed BOOLEAN, reason VARCHAR, subject VARCHAR, action VARCHAR)`

| Parameter      | Type    | Description |
|----------------|---------|-------------|
| `token`        | VARCHAR | Bearer access token (JWT or opaque, per validation mode; optional `Bearer ` prefix stripped). |
| `query_string` | VARCHAR | SQL statement to authorize, or `NULL` / `''` for AuthN-only verification. |

Stateless one-shot authentication and SQL AST authorization sharing the exact
same plaintext guard, server `SECRET` config, validation mode (`jwks`,
`introspect`, `tokeninfo`, `github_check`), decision cache, clock skew, policy
loader, policy evaluator, audit sink, and token scrubbing as
`quack_oauth_check_token` and `quack_oauth_check_authorization` — **without**
populating `session_principals`.

- **AuthN failure** (including `NULL` / empty / malformed / expired token):
  returns `{allowed: false, reason: 'authn:<reason>', subject: '', action: ''}`
  and emits `token_rejected`.
- **AuthN-only mode** (`query_string IS NULL` or `''`):
  returns `{allowed: true, reason: 'ok', subject: <sub/>, action: ''}` and emits
  `token_accepted` without running SQL AuthZ.
- **SQL AuthZ mode** (non-empty `query_string`):
  inspects the SQL AST and evaluates `policy_table` (honoring
  `quack_oauth_policy_default`) or the default scope policy, emitting
  `authz_allow` / `authz_deny`. Fails closed with
  `reason: 'authz:policy_load_failed'` when a configured `policy_table` cannot
  be loaded, and `reason: 'authz:parse_error'` on unsafe SQL or parse errors.

```sql
SELECT quack_oauth_authorize_sql('eyJhbGciOiJSUzI1NiIs...', 'SELECT * FROM t');
SELECT quack_oauth_authorize_sql('eyJhbGciOiJSUzI1NiIs...', NULL);  -- AuthN-only
```

---

### `quack_oauth_acquire`

`quack_oauth_acquire(secret_name VARCHAR) → VARCHAR`

| Parameter     | Type    | Description |
|---------------|---------|-------------|
| `secret_name` | VARCHAR | Name of a `quack_oauth` (client) SECRET. |

One-stop client orchestrator (R-C-2 / R-C-4). Returns a valid access token from the named client SECRET:
- If a cached `access_token` exists and is still fresh (based on `expires_at` with a safety margin), returns it immediately without network traffic.
- Otherwise it gets a new one: with the `refresh_token`, else with client credentials (as `quack_oauth_login`), else with a device login (as `quack_oauth_device_login`), whichever the SECRET has the fields for.
- If the provider refuses the refresh token, or its answer was lost, the next of these ways follows, and this refresh token is not sent again by `quack_oauth_acquire`. Without another way the error says that a new login is needed.
- If the provider is in trouble (5xx, no connection), the error says so and the next call tries again.

Designed for threading directly into DuckDB `ATTACH`:

```sql
ATTACH 'quack:rs.example.com:9494' AS rs (
    TYPE quack,
    token quack_oauth_acquire('cli')
);
```

---

### `quack_oauth_login`

`quack_oauth_login(secret_name VARCHAR) → VARCHAR`


| Parameter     | Type    | Description |
|---------------|---------|-------------|
| `secret_name` | VARCHAR | Name of a `quack_oauth` (client) SECRET. Must include `token_endpoint`, `client_id`, `client_secret`. |

Runs an RFC 6749 §4.4 `client_credentials` grant. POSTs the SECRET's
`token_endpoint` with `grant_type=client_credentials` (plus `scope` if
present), parses the JSON response, **persists** `access_token` and
`expires_at` (UTC ISO 8601) back onto the SECRET, and returns the new
`expires_at` timestamp. An answer without `expires_in` counts for 30
minutes.

What all functions that get a token have in common:

- A request takes at most 20 s with its one repeat and ends with Ctrl-C.
- `SET enable_external_access = false` refuses them before anything is sent.
- The SECRET is read again after the request and only its token fields change; type of storage and
  scope stay. If it has another client, endpoint, scope or login by then, nothing is stored:
  `quack_oauth_login: SECRET 'cli' was changed during the request and now has another client_id: the
  new tokens were not stored`.
- New tokens are committed at once and seen by all sessions, except in a transaction that was begun
  with `BEGIN`.

Use for machine-to-machine (service-account) flows.

> [!NOTE]
> Client authentication flows (`quack_oauth_login`, `quack_oauth_refresh`, and `quack_oauth_device_login`) require native networking (`unavailable_on_wasm`). On WebAssembly builds, invoking these client functions returns a platform-unavailable exception, whereas server-side validation functions (`quack_oauth_check_token`, `quack_oauth_check_authorization`) operate across all supported DuckDB architectures.

```sql

CREATE SECRET cli (
    TYPE quack_oauth,
    token_endpoint 'https://keycloak.example.com/realms/prod/protocol/openid-connect/token',
    client_id      'my-service',
    client_secret  's3cr3t',
    scope          'openid'
);
SELECT quack_oauth_login('cli');
```

---

### `quack_oauth_refresh`

`quack_oauth_refresh(secret_name VARCHAR) → VARCHAR`

| Parameter     | Type    | Description |
|---------------|---------|-------------|
| `secret_name` | VARCHAR | Name of a `quack_oauth` SECRET. Must include `token_endpoint`, `client_id`, `refresh_token`; `client_secret` required for confidential clients. |

Runs an RFC 6749 §6 `refresh_token` grant. POSTs `grant_type=refresh_token`,
persists the rotated `access_token` + `refresh_token` (if rotated) + new
`expires_at` back onto the SECRET, and returns the new `expires_at`
timestamp.
Public and confidential clients both supported.

Many providers replace the refresh token with each use and end the login if the old one comes again. So it
is sent again only if the provider cannot have seen it, and sessions that refresh the same login at the same
time share one request. Ctrl-C waits for the answer of a refresh that was sent. If the answer is lost, the
error says that a new login is needed; calling `quack_oauth_refresh` once more sends the old refresh token
again, at your own risk. If the new refresh token cannot be stored, the error says so; the next call stores
it, as long as DuckDB was not closed.

```sql
SELECT quack_oauth_refresh('cli');
```

---

### `quack_oauth_logout`

`quack_oauth_logout(secret_name VARCHAR) → BOOLEAN`

| Parameter     | Type    | Description |
|---------------|---------|-------------|
| `secret_name` | VARCHAR | Name of a `quack_oauth` (client) SECRET. |

Clears `access_token`, `refresh_token`, and `expires_at` on the named `quack_oauth` SECRET (R-C-8). Returns `true`. Use when a user or session explicitly logs out so that cached credentials are removed from local storage and cannot be reused. This process forgets the login, too, and a refresh that is under way does not store its tokens. Nothing is sent to the provider.

```sql
SELECT quack_oauth_logout('cli');
```

---

### `quack_oauth_device_login`

`quack_oauth_device_login(secret_name VARCHAR) → VARCHAR`


| Parameter     | Type    | Description |
|---------------|---------|-------------|
| `secret_name` | VARCHAR | Name of a `quack_oauth` SECRET. Must include `device_authorization_endpoint`, `token_endpoint`, `client_id`; `scope` optional. |

Runs the full RFC 8628 device authorization flow:

1. POST `device_authorization_endpoint` to mint a `device_code` +
   `user_code` + `verification_uri[_complete]`.
2. Print the verification URL + user code to **stderr** so the operator
   can complete it on a second device.
3. Poll `token_endpoint` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`,
   honouring RFC 8628 §3.5 errors (`authorization_pending`, `slow_down`
   back-off, `access_denied`, `expired_token`). A poll without an answer or with
   a 5xx does not end the login; the next one waits twice as long, at most 60 s.
4. On success, persist `access_token` + `refresh_token` + `expires_at`
   back onto the SECRET (a refresh token of the login before is removed) and return the new `expires_at` timestamp.

Use for interactive authentication on input-constrained devices.

```sql
CREATE SECRET cli (
    TYPE quack_oauth,
    device_authorization_endpoint 'https://login.example.com/oauth2/v2.0/devicecode',
    token_endpoint                'https://login.example.com/oauth2/v2.0/token',
    client_id                     'native-app'
);
SELECT quack_oauth_device_login('cli');
```

---

## Table functions

### `quack_oauth_diagnose`

`quack_oauth_diagnose() → TABLE(component VARCHAR, status VARCHAR, detail VARCHAR)`

No parameters. Returns seven rows (in alphabetical order on `component`)
with a status and a `detail` string of `key=value` pairs:

| `component`           | `status`                  | typical `detail` keys |
|-----------------------|---------------------------|------------------------|
| `decision_cache`      | `empty` \| `warm`         | `entries=` |
| `extension`           | `configured` \| `unconfigured` | `enabled= secret_name= validation_mode= provider=` |
| `idp_reachability`    | `reachable` \| `unreachable` \| `blocked` \| `unconfigured` \| `unavailable_on_wasm` | `uri= http_status= reason=` |
| `jwks_cache`          | `empty` \| `warm` \| `misses_only` | `entries= unknown_kids= min_refresh_s= min_refresh_floor= throttled= budget_throttled= kid_throttled= last_refresh_reason= last_throttled_at=` |
| `recent_decisions`    | `empty` \| `active`       | `count=N/CAP accepted= rejected= allowed= denied= refreshed= refresh_noop= refresh_failed=` |
| `session_principals`  | `empty` \| `active`       | `sessions=` |
| `token_checks`        | `unconfigured` \| `ok` \| `warning` | `issuer= audience=` (`checked` or `not_checked`; `tokeninfo` has no issuer), `app=checked` for `github_check` |

`token_checks` is `warning` when the active server secret names no `issuer` or no `audience` (and the
provider preset fills in none): tokens are then accepted whatever that claim says. In `introspect` mode
both are compared only when the provider's answer contains them.

`idp_reachability` sends one GET to `jwks_uri` (or `introspection_endpoint`) when the function runs, not
when it is planned. `uri=` shows no values of a query string. `reason=` says why there was no answer; it is the last
key and its value may contain spaces. The status is `blocked`, without a request, while
`enable_external_access` is `false`.

The `jwks_cache` detail string stably emits all 9 metrics across all states:
- `entries`: Count of currently cached valid signing keys.
- `unknown_kids`: Count of currently negative-cached unknown key IDs.
- `min_refresh_s`: Effective per-kid minimum refresh cooldown (in seconds).
- `min_refresh_floor`: Immutable startup floor in seconds (`QUACK_OAUTH_JWKS_MIN_REFRESH_S`, default 30).
- `throttled`: Total suppressed refresh attempts (`throttled = budget_throttled + kid_throttled`).
- `budget_throttled`: Refreshes suppressed by the 2-second global process-wide fetch budget.
- `kid_throttled`: Refreshes suppressed by the per-kid cooldown window.
- `last_refresh_reason`: Internal reason of the most recent refresh attempt (or `(none)` if never triggered).
- `last_throttled_at`: Unix epoch seconds of the most recent throttle event (or `0`).

### Breaking Changes

#### Roles kept apart from scopes (`quack_oauth_current_principal`, server-callback principal)
The principal no longer merges scopes and roles. `roles` holds only the token's `roles` claim;
`scopes` holds only `scope` (space-split) and `scp`.

- `quack_oauth_current_principal()`: `scopes` no longer contains the `roles` claim; a new last
  column `roles VARCHAR[]` (after `exp`) holds it. Queries that looked for a role in `scopes`
  read `roles` instead. Authorization is unchanged: `any_scope` and the default policy match
  either list.
- Server-callback mode (`QuackOauthPrincipal`, `QuackOauthLiveSession`, `QuackOauthSessionInfo`):
  `roles` no longer contains `scp` entries; they are in the new `scopes` field
  (`QuackOauthLiveSession::Scopes()`). The default admin check (`QuackOauthPolicy::admin_role`)
  matches roles only, so a scope named like the admin role no longer grants admin. A host
  that authorizes on scopes reads `principal.scopes` explicitly.

#### WebAssembly `idp_reachability` Status Rename
In prior releases, WebAssembly builds reported `skipped_wasm` for the `idp_reachability` component in `quack_oauth_diagnose()`. This has been renamed to `unavailable_on_wasm` to distinguish unsupported platform environments from runtime configuration skips.

**Dashboard Migration SQL:**
```sql
-- Before:
SELECT * FROM quack_oauth_diagnose() WHERE component = 'idp_reachability' AND status = 'skipped_wasm';

-- After (backward-compatible check):
SELECT * FROM quack_oauth_diagnose() WHERE component = 'idp_reachability' AND status IN ('unavailable_on_wasm', 'skipped_wasm');
```

```sql
SELECT * FROM quack_oauth_diagnose();

-- Recipe: Parse diagnose details into structured key-value metrics
SELECT component,
       split_part(kv, '=', 1) AS metric,
       split_part(kv, '=', 2) AS val
FROM (
    SELECT component, unnest(string_split(detail, ' ')) AS kv
    FROM quack_oauth_diagnose()
)
WHERE kv LIKE '%=%';
```


---

### `quack_oauth_audit_log`

```
quack_oauth_audit_log() → TABLE(
    timestamp_unix_s BIGINT,
    event_type       VARCHAR,    -- 'token_accepted'|'token_rejected'|'authz_allow'|'authz_deny'|'jwks_refresh'
    subject          VARCHAR,
    issuer           VARCHAR,
    kid              VARCHAR,
    token_hash       VARCHAR,    -- 8-hex-char SHA-256 prefix; never the raw token
    action           VARCHAR,    -- 'Attach'|'Scan'|'CopyTo'|'CopyFrom'|'ServeAdmin'; NULL for token events
    reason           VARCHAR     -- short stable code, e.g. 'ok', 'expired', 'rule allow', 'default deny'
)
```

Returns the current connection's in-memory audit ring (last 64 decisions) as a typed table.
It never enumerates another connection's events. Closing the connection destroys
its ring. Persistent audit tables and database logs remain operator-managed sinks.
Both `check_token` and `check_authorization` emit one event per row
they evaluate. The raw bearer token is never exposed — `token_hash` is
the first 8 hex characters of its SHA-256.

#### Audit reason codes

| `event_type` | `reason` | Description |
|---|---|---|
| `token_accepted` | `ok` | Token successfully verified against cached or fetched key/introspection. |
| `token_rejected` | `malformed` | Token could not be parsed as a JWT or bearer token. |
| `token_rejected` | `disallowed_algorithm` | Algorithm not in `allowed_algorithms` whitelist or forbidden (`none`, HMAC). |
| `token_rejected` | `invalid_signature` | Cryptographic signature verification failed. |
| `token_rejected` | `expired` | Token `exp` timestamp exceeded (accounting for clock skew). |
| `token_rejected` | `no_expiry` | JWT without an `exp` claim. |
| `token_rejected` | `not_yet_valid` | Token `nbf`/`iat` timestamp is in the future (accounting for clock skew). |
| `token_rejected` | `wrong_issuer` | Token `iss` does not match configured server `issuer`. |
| `token_rejected` | `wrong_audience` | Token `aud` does not match configured server `audience`. |
| `token_rejected` | `unsupported_key_type` | Key type or size unsupported (e.g. sub-2048-bit RSA). |
| `token_rejected` | `unusable_key` | Key contents unparseable or curve unrecognised (e.g. malformed base64url or missing parameters). |
| `token_rejected` | `unknown_kid` | Token `kid` was not found in the IdP's JWKS document. |
| `token_rejected` | `no_matching_key` | Token algorithm or use did not match any active key for the `kid` in the JWKS document. |
| `token_rejected` | `jwks_fetch_failed` | No usable answer from the JWKS or introspection endpoint. DuckDB's HTTP log (`CALL enable_logging('HTTP')`) says why. |
| `token_rejected` | `jwks_throttled` | Transient rejection: outbound JWKS fetch throttled by either global budget window (2s) on cold miss or per-kid negative-cache cooldown (`quack_oauth_jwks_min_refresh_s`, default 30s). Inspect `quack_oauth_diagnose().jwks_cache` detail counters (`budget_throttled` vs `kid_throttled`) to determine whether retry applies after the 2-second global window or after `min_refresh_s`. |
| `jwks_refresh` | `refresh_rotated` | IdP rotated key material under the same `kid`; fresh keys successfully ingested. |
| `jwks_refresh` | `refresh_revoked` | Previously cached key for kid was removed from authoritative 200 JWKS response. |
| `jwks_refresh` | `refresh_no_rotation` | JWKS re-fetched following verification failure, but contains no new key material. |
| `jwks_refresh` | `refresh_fetch_failed` | Outbound JWKS HTTP GET failed or returned non-200. |
| `jwks_refresh` | `refresh_parse_failed` | Outbound JWKS response was not valid JSON or contained no keys. |
| `jwks_refresh` | `refresh_kid_absent` | Fresh JWKS document did not contain the requested `kid` (first observation; cached key retained pending corroboration). |
| `jwks_refresh` | `refresh_kid_evicted` | Consecutive fresh JWKS documents confirmed `kid` absence; cached key authoritatively evicted (corroborated eviction across two consecutive observations). |
| `jwks_refresh` | `refresh_superseded` | Refresh discarded because a concurrent reservation committed first. |
| `authz_allow` | `rule allow` | Explicit allow rule matched in `policy_table`. |
| `authz_allow` | `default allow` | No rule matched; fallback to `quack_oauth_policy_default='allow'`. |
| `authz_deny` | `rule deny` | Explicit deny rule matched in `policy_table`. |
| `authz_deny` | `default deny` | No rule matched; fallback to `quack_oauth_policy_default='deny'`. |

> **Note on throttled refresh logging**: When a refresh attempt is suppressed by `min_refresh_s` or the 2-second global fetch budget window, internal reason codes `refresh_throttled` and `refresh_budget_throttled` are emitted directly to the DuckDB warning logger (`DUCKDB_LOG_WARNING`, deduplicated per vector chunk and throttled to once per 30s per unique sanitized key/reason/uri) rather than polluting the audit ring. The resulting token evaluation failure appears in the audit ring as `jwks_throttled` (for both cold misses and throttled cached-key refreshes), clearly distinguishing rate-limiting from cryptographic signature mismatches (`invalid_signature`). Detailed throttle breakdown is observable via `quack_oauth_diagnose().jwks_cache` (`budget_throttled` and `kid_throttled`).

##### Throttle Signal Mapping

When refresh rate-limiting triggers, throttle signals appear across three observation layers with corresponding retry guidance:

| Observation Source | Signal / Counter | Meaning | Recommended Action |
|--------------------|------------------|---------|---------------------|
| DuckDB Warning Log | `quack_oauth: JWKS refresh rate-limited by min_refresh_s for kid='...'` | Per-`kid` refresh suppressed within cooldown window | Retry request after `quack_oauth_jwks_min_refresh_s` (default 30s) |
| DuckDB Warning Log | `quack_oauth: JWKS refresh throttled by global fetch budget (2s window)` | Process-wide refresh budget exhausted (burst limit) | Retry request after 2s global window resets |
| `quack_oauth_diagnose()` | `jwks_cache: kid_throttled=<count>` | Cumulative count of per-`kid` cooldown throttles | Check if IdP keys rotated faster than configured `min_refresh_s` |
| `quack_oauth_diagnose()` | `jwks_cache: budget_throttled=<count>` | Cumulative count of global budget throttles | Check if high volume of unknown `kid` tokens hit server |
| `quack_oauth_audit_log()` | `event_type='token_rejected', reason='jwks_throttled'` | Token verification rejected because outbound JWKS refresh was throttled (cold miss or cached key) | Wait until cooldown expires before presenting token again |

###### Worked Example: Tracing a Throttled Request

Suppose an incoming token presents a rotated or unrecognized signature for `kid='key-2026'` while a refresh cooldown is active:

1. **DuckDB Warning Log** (server console or `duckdb_logs`):
   ```
   [WARNING] quack_oauth: JWKS refresh rate-limited by min_refresh_s for kid='key-2026'
   ```
2. **`quack_oauth_diagnose()`**:
   ```sql
   SELECT detail FROM quack_oauth_diagnose() WHERE component = 'jwks_cache';
   -- Returns: entries=1 unknown_kids=0 min_refresh_s=30 min_refresh_floor=30 throttled=1 budget_throttled=0 kid_throttled=1 last_refresh_reason=unusable_key last_throttled_at=1715000000
   ```
3. **`quack_oauth_audit_log()`**:
   ```sql
   SELECT event_type, reason FROM quack_oauth_audit_log() LIMIT 1;
   -- Returns: event_type='token_rejected', reason='jwks_throttled'
   ```

For persistent audit, set `audit_table` on the server SECRET to a SQL


table with the same column shape (BIGINT + 7 × VARCHAR); the extension
also INSERTs each event there.

```sql
SELECT timestamp_unix_s, event_type, subject, action, reason
FROM quack_oauth_audit_log()
ORDER BY timestamp_unix_s DESC
LIMIT 20;
```

---

## SECRET types

### SECRET type `quack_oauth_server`

The **resource-server** side. One per IdP / realm / tenant.

> [!WARNING]
> **SSRF and Privilege Boundary**: Creating `quack_oauth_server` SECRETs and assigning `quack_oauth_server_secret_name` are privileged operations. The extension performs outbound network requests to the configured `jwks_uri` and `introspection_endpoint`. Restrict SECRET creation to trusted database administrators, enforce HTTPS, and ensure URLs point strictly to legitimate identity providers.

| Field                       | Type    | Sensitive | Required | Description |

|-----------------------------|---------|-----------|----------|-------------|
| `issuer`                    | VARCHAR | no        | for `jwks` mode | OAuth issuer URL (the `iss` claim). |
| `audience`                  | VARCHAR | no        | recommended | Expected `aud` claim. |
| `jwks_uri`                  | VARCHAR | no        | for `jwks` mode | JWKS endpoint URL. |
| `policy_table`              | VARCHAR | no        | no       | Fully-qualified name of a SQL table holding authorization rules (see [Authorization policy](#authorization-policy)). E.g. `auth.policies`; use a schema that no write rule covers. |
| `audit_table`               | VARCHAR | no        | no       | Fully-qualified name of a SQL table the extension will INSERT one row into per auth decision. Schema: `(timestamp_unix_s BIGINT, event_type VARCHAR, subject VARCHAR, issuer VARCHAR, kid VARCHAR, token_hash VARCHAR, action VARCHAR, reason VARCHAR)`. The in-memory `quack_oauth_audit_log()` ring is always populated regardless of this field. |
| `introspection_endpoint`    | VARCHAR | no        | for `introspect` mode | RFC 7662 token introspection endpoint. |
| `introspect_client_id`      | VARCHAR | no        | for `introspect` mode | Client id for Basic auth on the introspection endpoint. |
| `introspect_client_secret`  | VARCHAR | **yes**   | for `introspect` mode | Client secret. Redacted in tracing. |
| `tenant_or_realm`           | VARCHAR | no        | for provider presets | Substituted into the provider preset URL templates. |

```sql
-- Manual (generic provider)
CREATE SECRET rs (
    TYPE quack_oauth_server,
    issuer    'https://keycloak.example.com/realms/prod',
    jwks_uri  'https://keycloak.example.com/realms/prod/protocol/openid-connect/certs',
    audience  'my-quack-api'
);

-- With introspection
CREATE SECRET rs_intr (
    TYPE quack_oauth_server,
    issuer                   'https://keycloak.example.com/realms/prod',
    introspection_endpoint   'https://keycloak.example.com/realms/prod/protocol/openid-connect/token/introspect',
    introspect_client_id     'my-quack-api',
    introspect_client_secret 'super-secret'
);
SET quack_oauth_validation_mode = 'introspect';

-- With a provider preset (issuer / jwks_uri / introspection auto-filled)
CREATE SECRET rs_kc (
    TYPE quack_oauth_server,
    tenant_or_realm 'prod'
);
SET quack_oauth_provider = 'keycloak';

-- With SQL-table policy. The table lives in this DuckDB database and
-- is managed with normal INSERT / UPDATE / DELETE. The rules must not
-- cover it, so it has a schema of its own.
CREATE SCHEMA auth;
CREATE TABLE auth.policies (
    priority       INTEGER NOT NULL,
    subject        VARCHAR,
    any_scope      VARCHAR[],
    actions        VARCHAR[],
    object_pattern VARCHAR,
    allow          BOOLEAN NOT NULL
);
INSERT INTO auth.policies VALUES
    (10, NULL, ['quack:read'],  ['Attach', 'Scan'],                       'main.*', true),
    (20, NULL, ['quack:write'], ['Attach', 'Scan', 'CopyTo', 'CopyFrom'], 'main.*', true);

CREATE SECRET rs_pol (
    TYPE quack_oauth_server,
    issuer       'https://keycloak.example.com/realms/prod',
    jwks_uri     'https://keycloak.example.com/realms/prod/protocol/openid-connect/certs',
    policy_table 'auth.policies'
);
```

### SECRET type `quack_oauth`

The **client** side. Holds endpoint URLs and the active tokens.

| Field                            | Type    | Sensitive | Description |
|----------------------------------|---------|-----------|-------------|
| `issuer`                         | VARCHAR | no        | OAuth issuer URL. |
| `client_id`                      | VARCHAR | no        | Client id at the IdP. |
| `client_secret`                  | VARCHAR | **yes**   | Client secret (confidential clients). Redacted in tracing. |
| `audience`                       | VARCHAR | no        | Requested audience (sent on `audience=` if the IdP supports it). |
| `scope`                          | VARCHAR | no        | Requested scope string. |
| `device_authorization_endpoint`  | VARCHAR | no        | RFC 8628 device authorization endpoint. |
| `token_endpoint`                 | VARCHAR | no        | RFC 6749 token endpoint. |
| `redirect_listener_port`         | INTEGER | no        | Reserved for the authorization-code-with-PKCE flow (future). |
| `access_token`                   | VARCHAR | **yes**   | Current access token. Filled by `quack_oauth_login` / `refresh` / `device_login`. |
| `refresh_token`                  | VARCHAR | **yes**   | Current refresh token. Same. |
| `expires_at`                     | VARCHAR | no        | UTC ISO 8601 expiry of `access_token`. |

```sql
CREATE SECRET cli (
    TYPE quack_oauth,
    token_endpoint 'https://keycloak.example.com/realms/prod/protocol/openid-connect/token',
    client_id      'my-service',
    client_secret  's3cr3t',
    scope          'openid'
);
```

---

## Settings

All settings are global (SET applies to the whole database). The settings of a check refuse `SET SESSION` and `RESET SESSION`: `quack_oauth_enabled`, `_validation_mode`, `_provider`, `_clock_skew_s`, `_jwks_min_refresh_s`, `_introspect_cache_s`, `_policy_default`, `_trust_plaintext` and `_server_secret_name`. `SET GLOBAL` stays possible for every connection until the operator runs `SET GLOBAL lock_configuration = true`. In server mode, quack's auth thread runs authentication and authorization callbacks on fresh `ClientContext` instances per incoming wire request; global scope ensures all connections observe the configured settings.

| Setting                              | Type    | Default     | Description |
|--------------------------------------|---------|-------------|-------------|
| `quack_oauth_enabled`                | BOOLEAN | `false`     | Master switch (R-S-1). Defaults off so `LOAD` is side-effect-free. |
| `quack_oauth_validation_mode`        | VARCHAR | `'jwks'`    | `jwks` \| `introspect` \| `tokeninfo` \| `github_check` (R-S-2). |
| `quack_oauth_provider`               | VARCHAR | `'generic'` | First-class preset: `entra` \| `google` \| `keycloak` \| `okta` \| `github` \| `generic` (R-S-12). |
| `quack_oauth_clock_skew_s`           | INTEGER | `60`        | Allowable clock skew (seconds) for JWT `exp`/`nbf`/`iat` (R-S-3). Enforces global scope and clamp range `[0, 3600]`. Negative values and values > 3600 are rejected. |
| `quack_oauth_jwks_min_refresh_s`     | INTEGER | `30`        | Min seconds between JWKS refreshes per kid (R-S-4). Clamped to `[startup_floor, 3600]`; cannot be lowered below the process startup floor (default 30, override via `QUACK_OAUTH_JWKS_MIN_REFRESH_S`). `RESET GLOBAL quack_oauth_jwks_min_refresh_s` restores the configured startup floor. Fixed limits: 2s global fetch budget window and 4 keys cached per kid. |


| `quack_oauth_introspect_cache_s`     | INTEGER | `30`        | How long a positive answer of the provider about a token counts in the modes `introspect`, `tokeninfo` and `github_check`: 0 (not stored) to 300, at most until the token's `exp` (R-S-5). So long a withdrawn token may still be accepted. |
| `quack_oauth_renew_skew_s`           | INTEGER | `60`        | Client refreshes the access token this many seconds before `expires_at` (R-C-2). |
| `quack_oauth_policy_default`         | VARCHAR | `'deny'`    | Default decision when no `policy_table` rule matches: `allow` or `deny` (R-S-7). |
| `quack_oauth_trust_plaintext`        | BOOLEAN | `false`     | Allow enabling auth without a TLS terminator (R-N-4). Disabled by default. |
| `quack_oauth_server_secret_name`     | VARCHAR | `''`        | Name of the `quack_oauth_server` SECRET that `check_token` reads from. |

---

## Key rotation

When identity providers (such as Microsoft Entra ID) rotate key material while reusing the same `kid`, cached keys will fail signature verification on new tokens. The extension automatically detects this and triggers a rate-limited, synchronous on-demand JWKS refresh on the request path to recover the new key without requiring process restart or cache invalidation.

- **Multi-key cache entry**: On a successful 200 OK JWKS fetch, cached keys for the target `kid` are synchronized with the keys currently published in the document, capped at 4 keys per `kid`. If a fetch fails or times out, all existing cached keys are preserved.
- **Corroborated sibling key eviction**: To protect against transient network glitches or partial IdP responses evicting valid keys, whole-`kid` absence of sibling keys from a 200 OK response during a key rotation refresh must be observed across **2 consecutive distinct refreshes** before the cached sibling key is evicted. Cold unknown-`kid` misses passively ingest discovered signing keys without incrementing absence counters or evicting unrelated cached keys, preventing unauthenticated callers presenting random `kid` values from triggering cache-eviction attacks. Sibling keys published with non-signing key usage (e.g. `use='enc'`) have their absence corroborated and are evicted after 2 consecutive absences, preventing non-signing keys from masquerading as valid signing keys. Existing keys continue to verify until absence is corroborated.
- **Multi-tenant partitioning**: JWKS documents, cached keys, and per-kid cooldowns are strictly partitioned by `(jwks_uri, kid)` composite keys. Refreshing or evicting keys for Tenant A cannot mutate, invalidate, leak across, or starve the per-kid refresh window for Tenant B. (The 2-second outbound fetch budget window operates as a process-global protection to prevent network storms).
- **Request-path latency**: Refreshes happen synchronously on the request thread encountering an unusable key signature failure against currently-cached keys, bounded by `quack_oauth_jwks_min_refresh_s` (default 30 seconds) per `kid` and a process-global fetch rate limit (2 seconds).
- **Starvation & DoS resistance**: Fresh key material fetched from the IdP over TLS is committed to the cache even if the triggering token fails verification, preventing forged or corrupted tokens from starving legitimate key rotation recovery. Cold misses during a fresh document window (<2s) reject immediately as `unknown_kid` without burning the global fetch slot. Tokens signed by valid cached keys verify directly from cache without outbound HTTP requests or refresh events, apart from the hourly confirmation of the keys. When an invalid-signature request triggers a rate-limited fetch that yields no new key material, `refresh_no_rotation` is audited.
- **Outage resilience vs revocation tradeoff**: Valid tokens signed by cached keys verify against local memory. Once a key was last seen at the IdP more than an hour ago, its next use asks for the JWKS again, so a key the IdP no longer publishes is dropped (after two consecutive refreshes without it). If the IdP does not answer, the cached keys stay in use and the next attempt follows after five minutes; the one request that makes the attempt waits for it. A key the IdP has not confirmed for 24 hours is not used any more. An IdP outage of less than that locks nobody out. When immediate token-level revocation is required prior to expiration, use `introspect` mode instead of `jwks`.
- **Troubleshooting**: If clients experience bursts of `invalid_signature` or `jwks_throttled` errors during an IdP rotation, inspect `quack_oauth_audit_log()` for `jwks_refresh` events and `quack_oauth_diagnose()` for granular throttle counters (`throttled=N`, `budget_throttled=N`, `kid_throttled=N`) on `jwks_cache`. Refresh rate-limiting is logged to the DuckDB logger as `quack_oauth: JWKS refresh rate-limited by min_refresh_s for kid='...'` or `quack_oauth: JWKS refresh throttled by global fetch budget (2s window) for kid='...'` (viewable via `SET enable_logging = true; SELECT * FROM duckdb_logs WHERE message LIKE 'quack_oauth:%';`); network failures appear as `refresh_fetch_failed`.

---

## Validation modes

| Mode           | Use when                                                                 | Cache behaviour |
|----------------|--------------------------------------------------------------------------|-----------------|
| `jwks`         | The IdP issues JWTs (RS256/384/512, ES256/384 on P-256/P-384, or EdDSA on Ed25519) and exposes a JWKS endpoint. | Per-`kid` JWKS cache + per-token decision cache. |
| `introspect`   | The IdP issues opaque tokens (or you want centralised revocation). RFC 7662. | Positive decisions cached up to `min(quack_oauth_introspect_cache_s, exp − now)`. **Negative** decisions never cached. |
| `tokeninfo`    | Google-style endpoints that return JSON claims directly for opaque tokens. | Same as `introspect`. |
| `github_check` | GitHub Apps validating user-to-server or installation tokens via GitHub REST API. | Same as `introspect`. |

---

## Provider presets

Setting `quack_oauth_provider` + the SECRET's `tenant_or_realm` field
auto-fills the issuer / JWKS / introspection URIs from a built-in
template, so the operator surface stays minimal for the common cases.

| Provider   | Tenant key       | Validation default | Notes |
|------------|------------------|--------------------|-------|
| `entra`    | tenant GUID      | `jwks`             | Microsoft Entra ID. Use a custom API scope (`api://<client_id>/.default`), **not** Microsoft Graph — Graph tokens carry a `nonce` in the JWT header and are not third-party-verifiable. |
| `google`   | (n/a)            | `tokeninfo`        | Service-account tokens have no `sub`; numbers may come back as JSON strings. |
| `keycloak` | realm name       | `jwks`             | Confidential client required for introspection. |
| `okta`     | (reserved)       | `jwks`             | Reserved for future auto-fill; configure `issuer` and `jwks_uri` explicitly on the SECRET (or use `generic`). |
| `github`   | (n/a)            | `github_check`     | GitHub-flavoured token check. |
| `generic`  | (n/a)            | per setting        | Fall back to manually-set `issuer` / `jwks_uri` / etc. |



---

## Authorization policy

Two modes, picked per server SECRET.

### Default policy (no `policy_table` set)

Scope-based, per R-S-8:

| Scope         | Allowed actions                       |
|---------------|---------------------------------------|
| `quack:read`  | `Attach`, `Scan`                      |
| `quack:write` | `Attach`, `Scan`, `CopyTo`, `CopyFrom` (write implies read) |
| `ServeAdmin`  | **never** granted by any scope        |

A role of the same name (`roles` claim) counts like the scope.

### SQL-table policy (`policy_table` set)

The policy lives in an operator-managed SQL table in the active
DuckDB database. The extension issues one `SELECT` per chunk and
evaluates the rules first-match-wins.

**Expected schema** (operator creates the table; column names matter):

```sql
CREATE TABLE auth.policies (
    priority  INTEGER NOT NULL,        -- ASC, first match wins
    subject   VARCHAR,                  -- NULL = match any subject
    any_scope VARCHAR[],                -- NULL or [] = no scope filter
    actions   VARCHAR[],                -- NULL or [] = match any action
    allow     BOOLEAN NOT NULL          -- decision when this rule matches
);
```

**Example**:

```sql
-- Allow anyone with `quack:read` to Attach + Scan.
-- Allow alice@example.com to also CopyTo.
-- Block bob@example.com entirely.
-- Everything else: deny (default).
INSERT INTO auth.policies VALUES
    (10, 'bob@example.com',   NULL,           NULL,                       false),
    (20, 'alice@example.com', NULL,           ['Attach', 'Scan', 'CopyTo'], true),
    (30, NULL,                ['quack:read'], ['Attach', 'Scan'],          true);
```

**Per-column semantics**:

| Column      | Type      | NULL / empty means | Matching |
|-------------|-----------|--------------------|----------|
| `priority`  | INTEGER   | NOT NULL — required | Rules sorted by ASC priority, deny before allow at the same priority; first match wins. |
| `subject`   | VARCHAR   | match any subject | Equality on `principal.subject`. |
| `any_scope` | VARCHAR[] | no scope filter | Match if **any** element is in `principal.scopes` (`scope`, `scp`) or `principal.roles` (`roles` claim). |
| `actions`   | VARCHAR[] | match any action | Match if `current_action` is in the list. Values must be one of `Attach` \| `Scan` \| `CopyTo` \| `CopyFrom` \| `ServeAdmin`. |
| `allow`     | BOOLEAN   | NOT NULL — required | Decision when this rule matches. |

`object_pattern` and `column_pattern` are optional, see the
[policy guide](docs/guides/authorization-policies.md#sql-policy-table-schema). A rule
without an `object_pattern` also covers the policy table itself: do not give it write actions.

**No-match fallback**: the `quack_oauth_policy_default` setting
(`'allow'` or `'deny'`, default `'deny'`) decides when no rule matched.

**Fail-closed**: if `policy_table` is set but the `SELECT` fails
(table missing, wrong schema, unknown action string), every call to
`quack_oauth_check_authorization` returns `false` — regardless of
principal — until the table is fixed.

**Hot updates**: an `INSERT` / `UPDATE` / `DELETE` against the policy
table takes effect on the next `check_authorization` call; no reload,
no restart. Use the host's normal transaction guarantees to make
multi-row policy changes atomic.
