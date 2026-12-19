# OAuth Security Principles & Architecture

This essay explains *why* `quack-oauth` is built the way it is. Instead of starting with SQL syntax, it starts from the concrete threats that appear the moment you expose a DuckDB server over the network via [`duckdb-quack`](https://github.com/duckdb/duckdb-quack), and builds the security model layer by layer.

For copy-pasteable setup and full parameter signatures, see [README.md](../../README.md), [API_REFERENCE.md](../../API_REFERENCE.md), and [architecture.md](../../architecture.md).

---

## 1. Authentication vs. Authorization: The Fundamental Split

A common mistake in data-server security is collapsing *"Who are you?"* and *"What SQL may you run?"* into a single check.

- **Authentication (AuthN)** answers: *Can this caller prove possession of a valid identity assertion issued by a trusted Identity Provider (IdP)?* In `quack-oauth`, that happens in `quack_oauth_check_token(...)` and yields a normalized `Principal` (`subject`, `issuer`, `scopes`, `exp`).
- **Authorization (AuthZ)** answers: *Given that verified `Principal` and the parsed SQL statement, is every referenced action, object, and column permitted?* In `quack-oauth`, that happens in `quack_oauth_check_authorization(session_id, query_string)` against a policy (`main.quack_oauth_policies` or the built-in default policy).

Why keep them strictly separate?

1. **Different lifetimes and rates of change.** IdP signing keys rotate over days or weeks; access-control rules change immediately when a team member moves or a table is classified. Keeping rules as SQL rows in your server's own DuckDB means `INSERT INTO main.policies` takes effect on the very next query — no IdP token minting, no restart, no YAML reload.
2. **Different failure modes.** If AuthN fails, the server cannot know *who* asked (`false` returned; reason logged in `quack_oauth_audit_log()`). If AuthZ fails, the server *knows* who asked and records an explicit `authz_deny` event with the matched rule or `default deny`.
3. **Different enforcement points.** AuthN validates a credential once per connect/token presentation; AuthZ inspects **every** SQL statement (`Attach`, `Scan`, `CopyTo`, `CopyFrom`, `ServeAdmin`, `Insert`, `Update`, `Delete`, `Ddl`, `Pragma`).

### What happens on the wire

```mermaid
sequenceDiagram
    participant C as Client (DuckDB)
    participant Q as Quack Server
    participant O as quack-oauth
    participant I as IdP (JWKS / Introspect)
    participant P as SQL Policy Table

    C->>Q: ATTACH ... (token = '<bearer>')
    Q->>O: quack_oauth_check_token(session_id, auth_string, _)
    O->>I: Fetch JWKS (cached by jwks_uri + kid)
    I-->>O: Public signing keys
    O->>O: Verify sig, alg, iss, aud, exp, nbf
    O-->>Q: true (Principal cached by session_id)

    C->>Q: SELECT col FROM main.orders
    Q->>O: quack_oauth_check_authorization(session_id, sql)
    O->>O: Re-check Principal expiry
    O->>P: Load rules ordered by priority
    O->>O: Evaluate ALL touched (object, column) cells
    O-->>Q: Allow / Deny (logged redacted to audit ring)
```

Notice the **default-deny invariant**: if no rule matches, or if the policy table fails to load, or if `session_id` is unknown, or if the cached `Principal` has expired, `quack_oauth_check_authorization` returns `false`. Fail-open is never an option.

---

## 2. How JWT & JWKS Verification Actually Works (and What Can Go Wrong)

A JWT carries three base64url-encoded segments: `header.payload.signature`. Nothing in `header` or `payload` may be trusted until the signature is cryptographically verified against a key fetched from a trusted `jwks_uri` — **never** a key or URL embedded inside the token itself.

### 2.1 Algorithm gating & confusion attacks

Two classic JWT bugs have compromised production systems repeatedly:

- **`alg: "none"` bypass:** A verifier trusts the token header saying "no signature needed" and accepts arbitrary claims.
- **Symmetric/asymmetric confusion (`HS256` with an RSA public key):** An attacker signs a forged payload using HMAC-SHA256 with the IdP's *public* RSA key (which is publicly downloadable from `jwks_uri`) as the HMAC secret. A naive verifier passes the public key into a generic verify call and accepts the forgery.

`quack-oauth` enforces strict defense-in-depth in `src/jwt_verify.cpp`:

- `none` and **every** `HS*` algorithm are **forbidden unconditionally** — even if someone tries to add them to `quack_oauth_allowed_algorithms`.
- Only asymmetric algorithms are allowed by default: `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, and `EdDSA` (Ed25519).
- Key shapes are checked strictly: RSA keys **must be at least 2048 bits** (sub-2048-bit RSA keys return `UnsupportedKeyType`); EC curves are restricted to `P-256` and `P-384`; OKP keys are restricted to `Ed25519`.
- Any mismatch between the token `alg` and the JWK key type fails closed as `InvalidSignature`.

### 2.2 Claims & clock skew

Cryptographic validity only proves *who signed the bytes*, not that the token is meant for *this* server or *right now*. `VerifyWithVerifier` checks:

- **`iss` (issuer):** Must match `expected_issuer` when configured (prevents tokens from another tenant or realm from authenticating here).
- **`aud` (audience):** Must match `expected_audience` when configured (prevents a token minted for an unrelated API from being replayed against your DuckDB server).
- **`exp` and `nbf` (time bounds):** Evaluated with an explicit clock and `quack_oauth_clock_skew_s` (clamped to `[0, 3600]` seconds). Why allow bounded skew at all? Because distributed hosts drift by a few seconds even with NTP; without a small skew window, valid freshly-minted tokens intermittently fail with `NotYetValid`. Allowing unbounded skew, however, keeps stolen expired tokens alive — hence the hard ceiling.

### 2.3 JWKS caching, key rotation & DoS resistance

Fetching `jwks_uri` on every SQL request would add network latency and make your IdP a single point of failure for query throughput. Caching forever, on the other hand, breaks zero-downtime key rotation.

`JwksCache` (`src/jwks_cache.cpp`) balances both pressures:

- **Composite cache key `(jwks_uri, kid)`:** Prevents one tenant's IdP key ID (e.g. `"key-1"`) from colliding with or overwriting another tenant's key material in the same process.
- **Negative-miss throttling (`quack_oauth_jwks_min_refresh_s`, clamped `[1, 3600]`):** An attacker sending random forged `kid` headers cannot hammer your IdP into a denial-of-service outage; repeated misses within the refresh window fail fast as `RateLimited` (`jwks_throttled` in `quack_oauth_audit_log()`).
- **Corroborated eviction on rotation:** A key cached under a `kid` is only evicted after it is observed absent across **two consecutive** JWKS refreshes (`consecutive_absent_count >= 2`). This avoids flapping during partial CDN propagation while still removing retired keys promptly.
- **Bounded memory:** Both total cached entries and keys per `kid` (`kMaxKeysPerKid`) are capped.

### 2.4 Why not always use JWKS? (Validation modes)

Not every IdP issues self-contained JWTs. `quack_oauth_validation_mode` supports four modes because real enterprises run all four:

| Mode | Token Shape | Revocation Latency | Network Call per Token? |
|---|---|---|---|
| `jwks` | Self-contained JWT | Up to token `exp` | Only on cache miss / refresh |
| `introspect` | Opaque or JWT (RFC 7662) | Bounded by `min(quack_oauth_introspect_cache_s, exp − now)`; negatives **never** cached | First call + cache expiry |
| `tokeninfo` | Google-style opaque token | Same cache discipline | First call + cache expiry |
| `github_check` | GitHub App token | Same cache discipline | First call + cache expiry |

The trade-off is fundamental: `jwks` gives minimal latency and high availability at the cost of waiting for short-lived `exp` on revocation; `introspect` gives near-instant revocation awareness at the cost of a synchronous round-trip to the IdP.

---

## 3. OAuth2 Token Acquisition Flows & Threat Models

How the client *obtains* a bearer token determines what credentials exist on the client machine and how dangerous a compromise is:

| Flow (`quack-oauth` Function) | Best For | Secret Material on Client | Primary Threat / Mitigation |
|---|---|---|---|
| **Client Credentials** (`quack_oauth_login(secret_name)`) | Headless ETL jobs, CI, service-to-service | `client_id` + `client_secret` | Secret theft grants machine identity → scope minimally, rotate regularly, store in redacted `TYPE quack_oauth` secret. |
| **Device Authorization** (`quack_oauth_device_login(secret_name)`) | Interactive CLIs, SSH terminals without a browser | Short-lived device code → user `access_token` / `refresh_token` | Phishing/approval fatigue → short TTL, explicit browser consent, per-user scopes. |
| **Refresh Token** (`quack_oauth_refresh(secret_name)`) | Renewing expired user sessions seamlessly | `refresh_token` | Stolen long-lived refresh token → rotate on use, revoke at IdP, clear via `quack_oauth_logout(secret_name)`. |
| **Orchestrator** (`quack_oauth_acquire(secret_name)`) | Standard client scripts (`ATTACH ... token`) | Same as underlying grant | Avoids ad-hoc token glue code that accidentally logs bearer strings to stdout or shell history. |

*(For interactive browser logins using Authorization Code + PKCE, acquire the JWT in your app/CLI via a browser flow and pass it to `ATTACH` or `SET mesh_principal_token` — DuckDB itself intentionally does not embed a web browser.)*

### Why `SecretManager` redaction matters

Every `TYPE quack_oauth` client secret redacts `client_secret`, `access_token`, and `refresh_token` (`redact_keys` in `src/secrets.cpp`). Every `TYPE quack_oauth_server` secret redacts `introspect_client_secret`. When an operator runs `FROM duckdb_secrets()`, credentials are masked instead of leaked into logs, screen shares, or bug reports. Likewise, `quack_oauth_audit_log()` hashes bearer tokens down to an 8-hex SHA-256 prefix — enough to correlate repeated rejections of the same token without storing a reusable credential.

---

## 4. Session Binding, Expiry & Transport Hygiene

On a shared Quack server, multiple clients connect concurrently inside one DuckDB process. `quack-oauth` stores each verified identity in `session_principals`, keyed by Quack's `session_id` (`src/include/quack_oauth_state.hpp`):

1. `quack_oauth_check_token(session_id, auth_string, _)` validates the bearer credential and stores the resulting `Principal` under `session_id`.
2. `quack_oauth_check_authorization(session_id, query_string)` looks up **that** `session_id`'s `Principal`. An unknown `session_id` is denied.
3. **Re-check expiry on every query:** Even if a client keeps a session open for hours after authenticating once, `IsPrincipalExpired(principal, now_s, clock_skew_s)` evicts the cached `Principal` and denies the query the moment `exp` passes.

### Why transport confidentiality is still mandatory

An OAuth bearer token is literally a *bearer* instrument: whoever intercepts it on the wire can replay it until `exp`. `quack-oauth` therefore includes a loopback plaintext guard (`src/plaintext_guard.cpp`): non-loopback `quack:` listeners (anything other than `localhost`, `127.0.0.0/8`, `::1`, or `[::1]`) must run over TLS unless an operator explicitly opts into `quack_oauth_trust_plaintext` (for example, inside a WireGuard/Tailscale/SSH-encrypted overlay where the transport hop is already encrypted).

---

## 5. SQL-Level Authorization & the Multi-Hop Confused-Deputy Problem

### 5.1 Multi-object, multi-column policy semantics

Policy rules are evaluated in ascending `priority` order (`src/policy.cpp`, `src/policy_table.cpp`). Each rule may constrain `subject`, `any_scope` (OR across listed scopes), `actions`, `object_pattern`, and `column_pattern` (case-insensitive `*`-glob matching).

Crucially, for any query touching multiple tables or columns, **all** touched `(object, column)` cells must be allowed. The very first `Deny` short-circuits the request. A rule granting `Scan` on `mes.orders` never accidentally allows a `JOIN` that also reads `hr.salaries`.

### 5.2 Defeating the confused deputy in `quack-mesh`

Now consider a multi-hop federated mesh: an analyst connects to `hub`, which routes a query through a `region` relay to `plant_17` (the owner of `mes.orders` and `hr.salaries`).

**Why is node-to-node authentication NOT enough here?**
If `hub` authenticated to `region` using a shared cluster token or node key, and `plant_17` trusted `region` to run arbitrary `SELECT`s on `hub`'s behalf, then `region` becomes a **confused deputy**: *any* user allowed to query `hub` could effectively read `hr.salaries` on `plant_17` with the full privileges of the mesh link, erasing user identity completely.

`quack-mesh` + `quack-oauth` solve this with **end-to-end bearer delegation**:

```mermaid
flowchart LR
    U["Analyst<br/>(Keycloak JWT: alice)"] -->|"SET mesh_principal_token = JWT"| H["hub<br/>(coordinator)"]
    H -->|"Ed25519-signed envelope<br/>carrying alice's JWT intact"| R["region<br/>(relay)"]
    R -->|"Forwards envelope untouched<br/>(cannot forge alice's sig)"| P["plant_17<br/>(table owner)"]
    P -->|"1. Verify Ed25519 link/origin<br/>2. quack-oauth verifies JWT<br/>3. Evaluate main.quack_oauth_policies"| DB[("mes.orders: ALLOW<br/>hr.salaries: DENY")]
```

1. **Relays never mint or upgrade user identity.** They only forward the signed envelope carrying the caller's original JWT untouched.
2. **Every envelope kind fails closed at the owner.** On `plant_17`, `quack-oauth` verifies the caller's JWT signature, expiry, issuer, audience, and policy table for `QUERY`, `CATALOG`, `STATS`, `PING`, `LSDB_DELTA`, and `TRACE` alike — a missing or tampered JWT fails with `MESH_AUTHN_FAILED`, and a policy violation fails with `MESH_AUTHZ_DENIED`.
3. **Node identity and user identity remain orthogonal.** Ed25519 link/envelope signatures prove *which machine* carried the message; `quack-oauth` proves *which human or workload* authorized the SQL statement.

For the complementary transport, Ed25519, TOFU, and `dns_txt` layers on the mesh side, see [`quack-mesh` — Security & Trust Principles](https://github.com/DataZooDE/quack-mesh/blob/main/docs/background/02-security-and-trust-principles.md).

---

## 6. Explicit Limitations & Operator Responsibilities

No security layer is magic. Keep these boundaries in mind:

- **No encryption inside the JWT itself:** Standard JWS tokens are *signed*, not encrypted. Anyone who can inspect the token string can read its claims (`sub`, `scope`, `email`). Protect tokens in transit (TLS / WireGuard / SSH) and never put secrets in claims.
- **Revocation window under `jwks`:** Between a user being disabled in your IdP and their JWT expiring, a cached-key `jwks` server will still accept the token. Keep access-token TTLs short (minutes, not days), or switch to `introspect` mode if immediate revocation is mandatory.
- **Policy table ownership:** Anyone with local write access to `main.quack_oauth_policies` on the server controls authorization. Restrict `ServeAdmin` / `Ddl` / `Insert` / `Update` / `Delete` on the policy table itself.
- **Session vs. global settings:** Treat `quack_oauth_server_secret_name` and policy tables as server-operator configuration; never allow untrusted client SQL to alter them.
