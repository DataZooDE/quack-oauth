# Changelog

## Unreleased

### Breaking

- **Policies with a `column_pattern`: every way to read all columns counts as `*`**, and `*` also matches a deny rule
  for one column: `SELECT *` of a table, `SUMMARIZE`, `COPY t TO`, `#2`, a whole row (`SELECT u FROM users u`), `users AS t(a, b)`,
  `NATURAL JOIN` and `MERGE … THEN UPDATE`. `ssn.lower()`, `info.k` and `USING (ssn)` count as reads of `ssn` and
  `info`. Before, these forms got around a rule. Principals without column rules are not affected.

### Fixed

- A token whose JSON is nested deeper than 64 levels is refused, and so is such an answer of a provider. A token of
  87 KB overflowed the stack and ended the process, before any signature was checked. Padding written as `%3d` is
  refused too: a token of 150 KB with it took more than 3 GB of memory.
- Policies: `memory.t`, `temp.t` and `t` of an attached database `db.t` were checked as schema and table, so a rule
  for `main.t` did not count for them. They are refused like `db.main.t`.
- Policies: SQL in a string and tables that a string names are refused: `json_execute_serialized_sql`,
  `json_serialize_plan` (also in server-callback mode), `histogram('t', col)`, `histogram_values`,
  `pragma_storage_info`, `duckdb_table_sample`, `create_external_resource` and `destroy_external_resource`.
- Policies: scalar functions named `quack_*`, `getenv` and `setval` are refused. With any read grant,
  `SELECT quack_oauth_acquire('…')` returned the access token of the server's own client secret.
- Policies: `SHOW <name>` is refused, because it returns the value of a setting (`SHOW http_proxy_password`), and so
  are `write_log` and `ATTACH` of anything but `'quack:…'`. With `quack:read`, `ATTACH '/any/path'` created a file.
- A statement with more than 1000 nested levels is refused. A `SELECT` from 50,000 joined tables, 200 KB that a client
  without any grant could send, overflowed the stack and ended the process.
- Policies: the new name of a renamed table and the target of a foreign key are checked as objects.
- Policies: the tables of a subquery in the `NEAREST … BY` expression of a join are checked.
- Policies: of rules with the same priority deny comes first. The order of the rows decided.

## v2026.12.25

### Breaking

- **`SET enable_external_access = false` blocks the requests of token checks.** With cached
  signing keys and stored decisions `quack_oauth_check_token`, `quack_oauth_authorize_sql` and
  the native `AuthenticateQuackOauthSession` go on; if a request is needed they end with
  `Permission Error: quack_oauth: <host> cannot be reached: enable_external_access is false in
  this session`. `quack_oauth_diagnose()` shows the status `blocked`. Login, refresh,
  device login, and `quack_oauth_acquire` without a valid token end with the same error before
  anything is sent.
- **Server-callback mode: a host that sets `enable_external_access = false` must set
  `QuackOauthServerConfig::allow_key_fetch_without_external_access = true` before
  `QuackOauthHost::Start`.** Otherwise a login that needs signing keys gets GW-A015; the audit
  detail, `VerifyBearerToken` and `PrefetchJwks` name the option. It allows GET requests to the
  configured `jwks_uri` addresses and nothing else, and cannot be set from SQL.
- Answers of a token endpoint are read more strictly: `token_type`, if there is one, must be
  `Bearer`, no field may occur twice, and the endpoint must be `https`, or `http` on this computer.
- The errors of login, refresh and device login end with the reason, for example
  `quack_oauth_refresh: token endpoint 'https://...' did not return a valid response: the site
  refused the refresh (invalid_grant): a new login is needed`. An address that cannot be used is an
  `Invalid Input Error`. `quack_oauth_acquire` names itself in the error of its refresh.
- A device login without a new refresh token removes the old one from the secret: it belongs to the
  login before.
- An interrupted token check and one with an address that cannot be used are errors of the
  statement, no longer `false`.
- `SSL_CERT_FILE` names all certificates that the extension trusts, in every kind of request; the
  system's directory of certificates and `SSL_CERT_DIR` are not read in addition.

### Fixed

- A program that ends right after a broken request no longer crashes in rare cases (OpenSSL cleaned up at process exit
  while a request still used it).
- Telemetry obeys `enable_external_access = false`, and a telemetry server that hangs up no
  longer ends the process (SIGPIPE on Linux and macOS).
- An identity provider that dropped a TLS connection ended the whole process without a
  message (SIGPIPE on Linux and macOS): login, refresh, device login and token checks now
  report an ordinary failure.
- A token check without the quack extension took more than 20 ms of CPU, because it listed all
  functions to find out that there is no listener; now it takes less than 1 ms. It also made
  DuckDB install and load quack, for each check anew if that failed. It no longer does.
- A token check ends with Ctrl-C and `max_execution_time`, also during the pause before its one
  repeat. It takes at most 20 s; a provider that sent one byte at a time held it for ever.
- A session that needs signing keys while another one fetches them waits for that request. It
  was refused with `jwks_throttled` although its token was good.
- After a refresh of a signing key that failed, the key counts only if it is still cached.
- `quack_oauth_introspect_cache_s` works, from 0 (store nothing) to 300. It had no effect: a
  decision always counted for 30 s.
- `EXPLAIN` and `PREPARE` of `quack_oauth_diagnose()` send no request.
- An answer of the provider that is larger than 1 MiB is refused.
- `AuthenticateQuackOauthSession` in an explicit transaction that was already aborted kept the
  old principal of the session. It is removed.
- Server-callback mode: with `tls` and `ssl_cert_file` the host did not start if the certificate
  was made for a DNS name or signed by an authority that the file does not contain. It now
  compares the listener's certificate with the first one of the file, read once at `Start`.
- Server-callback mode: the statement of a session that was revoked during its login could get
  GW-A012 instead of GW-A008. It was refused either way.
- Server-callback mode: `Stop` ends a running request for signing keys. It could go on for up
  to `jwks_wait_ms`.
- `quack_oauth_refresh` and `quack_oauth_acquire` send a refresh token once. After a lost answer it
  was sent up to three times, which some providers take for a theft and end the login. Now the error
  says that a new login is needed, and `quack_oauth_acquire` does not send this token again; only a
  call of `quack_oauth_refresh` by the user does.
- Sessions that need a refresh of the same login at the same time share one request.
- New tokens go into the secret as it is after the request; only the token fields change. If it
  has another client, endpoint, scope or login by then, or was dropped, nothing is stored and the
  error says so. An old copy was written back, or the new tokens were lost in a write conflict.
- New tokens are kept when the rest of the statement fails. If they could not be stored, or the
  transaction was rolled back, DuckDB remembers until it is closed what the refresh token was
  exchanged for, and the next call stores it.
- `quack_oauth_acquire` goes on with client credentials, then with the device login, if the provider
  refuses the refresh token. It failed for ever.
- A device login goes on after a poll without an answer or with a 5xx, and reads
  `authorization_pending` and `slow_down` with any status. A pause is at most 60 s. Control
  characters of the provider no longer reach the terminal.
- Login, refresh and device login end with Ctrl-C and `max_execution_time`, also during a pause. A
  refresh that was sent waits for its answer, at most 20 s, and keeps the new tokens. A request takes
  at most 20 s.
- A token without `expires_in` counts for 30 minutes. It counted as expired.
- `quack_oauth_logout` during a refresh stays a logout.

### Added

- Requests of token checks and token requests appear in DuckDB's HTTP log (`CALL enable_logging('HTTP')`), one entry
  for each try, without headers and without the values of the query string. They obey a
  `Retry-After` that fits into the 20 s, use a connection again, and name themselves
  `quack-oauth/<version>`.
- Server-callback mode: the requests for signing keys and the host's messages to its own quack
  are in DuckDB's HTTP log, without session ids and tokens. `Retry-After` is obeyed if it fits
  into `jwks_wait_ms` or the time of the prefetch. A login refused for want of keys has the
  reason in its audit detail and in `QuackOauthVerifyOutcome::detail`.
- `quack_oauth_diagnose()` says why the identity provider was not reached (`reason=`).

## v2026.12.24 and earlier

### Breaking

- **Roles are kept apart from scopes.** The principal used to merge the token's scopes
  into its roles (server-callback mode: `scp` into `QuackOauthPrincipal::roles`) and its
  roles into its scopes (SQL mode: `roles` into `Principal::scopes`). Now `roles` holds
  only the token's `roles` claim and a separate `scopes` list holds `scope` (space-split)
  and `scp`.
  - Server-callback mode: new fields `QuackOauthPrincipal::scopes`,
    `QuackOauthSessionInfo::roles` / `scopes`, `quack_oauth::SessionEntry::scopes` and
    `QuackOauthLiveSession::Scopes()`. The default admin check (`QuackOauthPolicy::admin_role`)
    and every policy call-out see roles only, so a scope named like a role (for example an
    Entra `scp` of `gw-admin`) no longer grants that role. A host that authorizes on scopes
    reads `principal.scopes` explicitly.
  - SQL mode: `quack_oauth_current_principal()` has a new last column `roles VARCHAR[]`;
    `scopes` no longer contains roles. `any_scope` in the policy table and the default
    policy (`quack:read` / `quack:write`) still match either list, so authorization
    decisions do not change.

### Added

- `quack_oauth_diagnose()` has a row `token_checks`: `warning` when the active configuration
  checks no issuer or no audience.
- **Stateless one-shot authorization (`quack_oauth_authorize_sql`)**:
  New native scalar function `quack_oauth_authorize_sql(token VARCHAR, query_string VARCHAR) -> STRUCT(allowed BOOLEAN, reason VARCHAR, subject VARCHAR, action VARCHAR)` sharing 100% of token validation (`EnforcePlaintextGuard`, `LoadServerConfig`, `jwks` / `introspect` / `tokeninfo` / `github_check`, `decision_cache`, `clock_skew_s`, audit emission, and `SecureScrub`) and policy loading (`policy_table` + `quack_oauth_policy_default`) with `quack_oauth_check_token` and `quack_oauth_check_authorization` without mutating `session_principals`. Supports AuthN-only mode when `query_string` is `NULL` or `''` and fails closed on token failures (`authn:*`), policy load failures (`authz:policy_load_failed`), and unsafe SQL / parse errors (`authz:parse_error`).
- **Authorization hooks at Start** (erpl-gateway G4 review F4):
  `QuackOauthHostOptions::authorization_hooks` (`vector<QuackOauthAuthorizationHook>`).
  Start installs them before it sets quack's callbacks and before `quack_serve` opens the
  port, so the very first statement is decided with them. An empty hook fails Start before
  anything listens. `QuackOauthHost::RegisterAuthorizationHook` keeps working (it appends
  after the options' hooks) but is deprecated: statements authorized before it returns ran
  without the hook.
- **Statement kind in the hook context** (G4 review F3): `QuackOauthAuthzContext::kind`,
  enum `QuackOauthStatementKind { ToolCall, Transaction, Admin }`. Non-admin statements
  passed the closed grammar (`ToolCall`: `pack`/`tool` set and allowed by the policy;
  `Transaction`: BEGIN/COMMIT/ROLLBACK); `Admin`: an admin's SQL, which skips the grammar.
  Rejected statements never reach a hook. Note that the quack client wraps a query on an
  attached catalog in its own BEGIN/COMMIT, so hooks see `Transaction` around tool calls.
- **Tool call-out denials with their own text** (G4): `QuackOauthPolicy::tool` returns
  `QuackOauthToolAnswer`, which converts implicitly from `QuackOauthToolDecision` (a
  call-out that returns the enum compiles and behaves as before).
  `QuackOauthToolAnswer::Deny(error, what, detail)` denies with its own `<what>` and audit
  detail; the code is clamped like a hook's (A005-A008, A011, anything else becomes GW-A005).
  A bare `Denied` keeps the catalogue text.

### Changed

- **Settings of a check have no session scope**: `SET SESSION` and `RESET SESSION` are refused
  for `quack_oauth_enabled`, `quack_oauth_validation_mode`, `quack_oauth_provider`,
  `quack_oauth_introspect_cache_s`, `quack_oauth_policy_default`, `quack_oauth_trust_plaintext`
  and `quack_oauth_server_secret_name`, as they were for `quack_oauth_clock_skew_s` and
  `quack_oauth_jwks_min_refresh_s`. `SET` without a scope and `SET GLOBAL` work as before. Run
  `SET GLOBAL lock_configuration = true` after the configuration to keep it (see README).
- **A JWT without `exp` is refused** (audit reason `no_expiry`) in `jwks` mode, and an
  introspection answer whose `exp` lies in the past beyond `quack_oauth_clock_skew_s` is refused
  (`expired`). An introspection or tokeninfo answer without `exp` is accepted as before.
- **Cached signing keys have an age**: a key last seen at the identity provider over an hour ago
  is confirmed on its next use, and a key not confirmed for 24 hours is not used any more. When
  the provider does not answer, the cached keys stay in use until then. Applies to `jwks` mode
  and to server-callback mode.
- **`roles` claim: a scalar string is one role** (G4 review F1), as flapi reads it, so the
  same token gives the same roles on the SQL and the MCP door. An array keeps its string
  items; absent or any other type means no roles. A `roles: null` claim no longer makes the
  token unparseable.
- **GW-A005 fix text** (G4 review F6): "Ask a gateway admin to grant the tool:
  `policies.grants` in gateway.yaml, then `erpl-gateway policies reload`." (was
  "... (Settings > Policies)", a page the gateway does not have yet). erpl-gateway's
  `src/core/error_codes.inc` carries the same text.

### Fixed

- The decision cache is keyed by the validation mode, the endpoint, the client id, the expected
  issuer and audience and the token. After a change of the configuration, or with several server
  secrets in one database, a token is asked about again instead of being answered from a decision
  made under another configuration.
- The time a token is judged by is read after the requests to the identity provider, and for
  every row of a query, so a token that ends while the provider answers is refused.
- When the listeners of a loaded quack cannot be listed, `quack_oauth_check_token` and
  `AuthenticateQuackOauthSession` refuse the token instead of assuming there is no listener
  without TLS. `quack_oauth_trust_plaintext = true` skips this check as before.
- A token issued in the future (`iat`, or `nbf`, beyond `clock_skew_s`) is reported as not
  valid yet instead of expired: `VerifyResult::NotYetValid` / GW-A014 "the token is not
  valid yet (issued in the future)", whose fix text says the clocks of the gateway host
  and the identity provider differ by more than `clock_skew_s` and to sync them (NTP).
  Expired tokens keep GW-A003 "the token has expired".
