<a name="top"></a>

<h1 align="center">quack-oauth</h1>
<p align="center"><strong>OAuth 2.1 / OIDC authentication and SQL-table RBAC/ABAC authorization for DuckDB Quack</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://duckdb.org"><img src="https://img.shields.io/badge/DuckDB-2.0.1-green.svg" alt="DuckDB 2.0.1"></a>
  <a href="https://github.com/DataZooDE/quack-oauth/actions/workflows/MainDistributionPipeline.yml"><img src="https://img.shields.io/github/actions/workflow/status/DataZooDE/quack-oauth/MainDistributionPipeline.yml?label=CI" alt="CI"></a>
</p>

<p align="center"><img src="docs/assets/header.svg" alt="quack-oauth validates OAuth 2.1 / OIDC bearer tokens from clients, AI agents, and quack-mesh peers against IdPs, inspects DuckDB SQL ASTs, evaluates SQL-table ABAC policies, and emits redacted audit logs" width="880"></p>

`quack-oauth` replaces [`duckdb-quack`](https://github.com/duckdb/duckdb-quack)'s stub auth callbacks with real OIDC/OAuth 2.1 token validation and parser-driven SQL authorization — zero YAML, zero sidecars, and redacted audit logging inside DuckDB.

- **Four validation modes:** `jwks` (local signature check), `introspect` (RFC 7662), `tokeninfo` (Google opaque tokens), and `github_check` — with presets for Keycloak, Entra ID, Google, GitHub, and generic OIDC.
- **Client-side OAuth flows:** `client_credentials`, `refresh_token`, and RFC 8628 `device_code` orchestrated through `quack_oauth_acquire()` and typed DuckDB `SECRET`s.
- **SQL-native RBAC/ABAC policies:** Hot-reloadable rules stored in a regular DuckDB table (`policy_table`) with fail-closed semantics and legacy 5-column compatibility.
- **Parser-driven SQL AST inspection:** Classifies actions (`Scan`, `Insert`, `Update`, `Delete`, `Ddl`, `CopyTo`, `CopyFrom`, `Attach`, `Pragma`, `ServeAdmin`) and gates tables, table functions (`fn:`), and projected columns (`pii:read` on `ssn`).
- **Redacted audit & diagnostics:** Every allow/deny emits structured events (`sha256[:8]` token hash, never raw bearers) to an in-memory ring, DuckDB logger, and optional `audit_table`, plus `quack_oauth_diagnose()`.

Who it is for: multi-tenant DuckDB `quack` server operators, MCP / AI-agent data gateways enforcing per-user SQL policies, and [`quack-mesh`](https://github.com/DataZooDE/quack-mesh) deployments delegating end-to-end caller JWT verification and SQL AuthZ.

---

## Install & Load

Prebuilt binaries target **DuckDB v2.0.1** (CI also checks **v1.5.6** compatibility). Start DuckDB with `-unsigned` to load unsigned binaries:

```sql
INSTALL httpfs FROM core; -- DuckDB needs it for an https repository
INSTALL 'quack_oauth' FROM 'https://get.erpl.io';
LOAD 'quack_oauth';
```

Available for Linux amd64/arm64, macOS amd64/arm64, Windows amd64, and wasm32 (server authz/policy/diagnostics). For source builds, see [Building & Testing](#building--testing).

> Upgrading from legacy 3-arg SQL session callbacks? See [Session Isolation & Migration](docs/SESSION_ISOLATION.md).

---

## Quick Start

Choose the integration path that fits your architecture:

### A. Stateless one-shot authorization (recommended for `quack-mesh` & embedders)

Validate a bearer JWT and authorize a SQL statement in a single call — no `session_principals` state is stored, and every decision hits the official audit log:

```sql
CREATE SECRET rs (
    TYPE quack_oauth_server,
    tenant_or_realm 'https://keycloak.example.com/realms/prod',
    audience        'my-quack-api',
    policy_table    'auth.policies',
    audit_table     'auth.audit'
);
SET quack_oauth_provider           = 'keycloak';
SET quack_oauth_server_secret_name = 'rs';

-- A schema of its own: the grants on main.* below must not cover the rules and the audit log.
CREATE SCHEMA auth;
CREATE TABLE auth.policies (
    priority       INTEGER NOT NULL,
    subject        VARCHAR,
    any_scope      VARCHAR[],
    actions        VARCHAR[],
    object_pattern VARCHAR,
    column_pattern VARCHAR,
    allow          BOOLEAN NOT NULL
);
INSERT INTO auth.policies VALUES
    (10, NULL, ['quack:read'],  ['Attach', 'Scan'],                       'main.*', NULL, true),
    (20, NULL, ['quack:write'], ['Insert', 'Update', 'Delete', 'CopyTo'], 'main.*', NULL, true);

CREATE TABLE auth.audit (
    timestamp_unix_s BIGINT, event_type VARCHAR, subject VARCHAR,
    issuer VARCHAR, kid VARCHAR, token_hash VARCHAR,
    action VARCHAR, reason VARCHAR
);

-- Full AuthN + SQL AST AuthZ -> STRUCT(allowed, reason, subject, action)
SELECT quack_oauth_authorize_sql('eyJhbGciOiJSUzI1NiIs...', 'SELECT * FROM main.orders');

-- AuthN-only mode (NULL or empty query_string)
SELECT quack_oauth_authorize_sql('eyJhbGciOiJSUzI1NiIs...', NULL);
```

<p align="center"><img src="docs/assets/authz-pipeline.svg" alt="quack_oauth_authorize_sql pipeline combining verified JWT claims, SQL AST objects and actions, and priority-ordered SQL policy rules into a structured decision and redacted audit record" width="880"></p>

### B. Client token acquisition & native host integration

On the client side, store IdP credentials in a persistent `TYPE quack_oauth` secret and let `quack_oauth_acquire()` handle minting and refresh:

```sql
CREATE PERSISTENT SECRET cli (
    TYPE quack_oauth,
    token_endpoint 'https://keycloak.example.com/realms/prod/protocol/openid-connect/token',
    client_id      'my-client-id',
    client_secret  'my-client-secret',
    scope          'openid quack:read'
);

ATTACH 'quack:server.example.com:9494' AS srv (
    TYPE quack,
    token quack_oauth_acquire('cli')
);
SELECT * FROM srv.main.orders;
```

For multi-session servers, bind authenticated connections via the C++ native API `AuthenticateQuackOauthSession(ClientContext &, session_id, token)` and evaluate queries with `quack_oauth_check_authorization(session_id, query_string)` — see [Session Isolation & Migration](docs/SESSION_ISOLATION.md).

---

## Quick SQL Surface

| Name | Kind | Purpose |
|---|---|---|
| `quack_oauth_authorize_sql(token, query)` | scalar | Stateless one-shot AuthN + SQL AST AuthZ returning `STRUCT(allowed, reason, subject, action)` |
| `quack_oauth_check_token(token)` | scalar | Validate a single bearer token against the active server `SECRET` |
| `quack_oauth_check_authorization(session_id, query)` | scalar | Authorize SQL for a native host-bound session |
| `quack_oauth_acquire(secret_name)` | scalar | Mint or refresh a client access token for `ATTACH` |
| `quack_oauth_login` / `refresh` / `logout` / `device_login` | scalar | Individual OAuth 2.1 grant helpers |
| `quack_oauth_inspect_sql(sql)` | table | Dry-run DuckDB parser showing `action`, `objects`, `columns`, `unsafe`, `error` |
| `quack_oauth_audit_log()` | table | Last 64 connection-local audit events (token redacted to `sha256[:8]`) |
| `quack_oauth_diagnose()` | table | Config, cache, IdP reachability, and audit-ring health snapshot |
| `TYPE quack_oauth_server` / `TYPE quack_oauth` | secret | Server validation/policy/audit config and client OAuth credentials |
| `quack_oauth_provider` / `validation_mode` / `policy_default` | setting | Select IdP preset, validation mode, and fallback policy (`deny` / `allow`) |

Full parameter and return-type docs: [API_REFERENCE.md](API_REFERENCE.md) (or query `duckdb_functions() WHERE function_name LIKE 'quack_oauth%'`).

---

## Choosing a Validation Mode & Provider

| `validation_mode` | Best for | Latency | Revocation | Cache |
|---|---|---|---|---|
| `jwks` *(default)* | Keycloak, Entra ID, custom OIDC JWTs | Zero RTT on warm cache | At `exp` / key rotation | Per-`kid` JWKS cache |
| `introspect` | Confidential clients needing hot revocation (RFC 7662) | 1 RTT on miss | Immediate (TTL-bounded) | Positive only, capped at `exp` |
| `tokeninfo` | Google opaque access tokens | 1 RTT on miss | Immediate (TTL-bounded) | Positive only |
| `github_check` | GitHub App opaque tokens | 1 RTT on miss | Immediate (TTL-bounded) | Positive only |

Built-in presets (`SET quack_oauth_provider = ...`): **`keycloak`**, **`entra`**, **`google`**, **`github`**, **`generic`** (`okta` reserved — use explicit URLs). See **[Identity Providers & Validation Modes](docs/guides/providers.md)** for full Entra v1/v2, app-role, Google, GitHub, and generic OIDC recipes.

---

## Authorization Policies

| Policy layer | When to use | Object / column gating |
|---|---|---|
| Default scopes (no `policy_table`) | Prototyping (`quack:read`, `quack:write`; admin actions always denied) | Action-only |
| SQL `policy_table` | Production multi-tenant RBAC/ABAC, hot-reloadable via `INSERT`/`DELETE` | Yes (`schema.table`, `fn:<func>`, column globs) |
| `quack_oauth_authorize_sql(token, query)` | Stateless verification inside `quack-mesh`, MCP servers, or embedders | Uses whichever layer above is configured |

Column-level PII protection (Level 5) fits in 3 rules:

```sql
INSERT INTO auth.policies VALUES
    ( 5, NULL, ['pii:read'], ['Scan'], 'main.users', 'ssn',  true),
    (20, NULL, ['analyst'],  ['Scan'], 'main.users', 'ssn',  false),
    (30, NULL, ['analyst'],  ['Scan'], 'main.users', NULL,   true);
-- Diagnose any denial locally without executing the query:
SELECT action, objects, columns, unsafe FROM quack_oauth_inspect_sql('SELECT ssn FROM main.users');
```

See **[Authorization & SQL Policy Tables](docs/guides/authorization-policies.md)** for all 10 actions, `fn:` table-function gating, Policy Levels 0–8, 5-column migration, parse-only trust boundaries, and rolling grants.

**Lock the configuration.** The settings that decide about a token or a statement hold for the whole database and have no session scope. Any connection that may run `SET GLOBAL` can still change them, so an operator locks them after the configuration:

```sql
SET GLOBAL lock_configuration = true; -- after the last quack_oauth_* setting; it stays until the database is closed
```

The lock covers settings, not data: decide also who may run `CREATE SECRET`, and keep the `policy_table` and the `audit_table` in a schema that no rule grants.

Inspect decisions across three sinks (`quack_oauth_audit_log()`, `audit_table`, and DuckDB logger):

```sql
SELECT * FROM auth.audit ORDER BY timestamp_unix_s DESC LIMIT 20;
SELECT * FROM quack_oauth_diagnose();
```

---

## Try the Demo

```bash
git clone https://github.com/DataZooDE/quack-oauth && cd quack-oauth
make demo
```

Brings up Keycloak via Docker Compose, acquires a token, creates a server `SECRET` and policy table, runs allow/deny queries, prints `quack_oauth_audit_log()` and `quack_oauth_diagnose()`, and tears the container down.

---

## Quack Ecosystem

| Extension | What it solves | Use standalone when… | Combined in the Quack Suite |
|---|---|---|---|
| [`quack-mesh`](https://github.com/DataZooDE/quack-mesh) | Multi-hop P2P DuckDB meshes, federated semi-joins & `UNION ALL` pushdown | Joining tables across segmented networks or sharded DuckDBs as `node.schema.table` | Orchestrates peer routing & federation; delegates tunnels to `quack-tunnel` and AuthN/AuthZ to `quack-oauth` |
| [`quack-tunnel`](https://github.com/DataZooDE/quack-tunnel) | Zero-daemon TCP tunnels over SSH, Tailscale (`tsnet`), or NetBird | Reaching private SAP/HTTP/Postgres/DuckDB behind NAT/firewalls, or exporting one DuckDB/DuckLake onto a mesh | Provides `via_tunnel` links & `tunnel_peers()` discovery for `quack-mesh` |
| [`quack-oauth`](https://github.com/DataZooDE/quack-oauth) | OAuth 2.1 / OIDC JWT validation + SQL-table RBAC/ABAC & audit trail | Securing a DuckDB `quack` server or embedder with Keycloak, Entra ID, Google, or GitHub | Provides end-to-end caller JWT verification & SQL AST AuthZ (`quack_oauth_authorize_sql`) for `quack-mesh` |

Pairs naturally with [`anofox-visualization`](https://github.com/DataZooDE/anofox-visualization) for inspecting mesh topologies and query traces.

---

## Building & Testing

Prerequisites: C++17 toolchain, CMake 3.10+, Ninja, and [vcpkg](https://github.com/microsoft/vcpkg).

```bash
export VCPKG_ROOT=/path/to/vcpkg
export VCPKG_TOOLCHAIN_PATH=$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake
GEN=ninja make release         # builds build/release/duckdb + quack_oauth.duckdb_extension
make unit_test                 # Catch2 pure-logic unit tests
make test                      # DuckDB SQL tests
make security_test             # native session-isolation & authorize_sql loopback IdP suite
make smoke_static              # verify static-linkage allowlist
make verify_readme             # verify README SQL snippets against the built extension
```

---

## Documentation

| Document | Topic |
|---|---|
| [Identity Providers & Validation Modes](docs/guides/providers.md) | Keycloak, Entra ID (v1/v2, app roles), Google, GitHub, generic OIDC |
| [Authorization & SQL Policy Tables](docs/guides/authorization-policies.md) | Actions, `fn:` gating, Policy Levels 0–8, parse-only trust boundary, audit sinks |
| [OAuth Security Principles](docs/background/01-oauth-security-principles.md) | First-principles guide to AuthN/AuthZ, JWT/JWKS attacks, and confused-deputy defense |
| [Session Isolation & Migration](docs/SESSION_ISOLATION.md) | Native host contract & upgrade notes from legacy SQL callbacks |
| [API_REFERENCE.md](API_REFERENCE.md) | Complete function, `SECRET`, setting, and [key rotation](API_REFERENCE.md#key-rotation) reference |
| [architecture.md](architecture.md) · [requirements.md](requirements.md) | arc42 architecture and functional specification |
| [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md) · [e2e/README.md](e2e/README.md) · [CLAUDE.md](CLAUDE.md) | Testing policy, Python E2E harness, and contributor guide |

---

## Feedback & Telemetry

Hit a bug or an IdP quirk? Please [open an issue](https://github.com/DataZooDE/quack-oauth/issues). Silence the daily interactive load banner with `SET datazoo_banner = false;` or `DATAZOO_NO_BANNER=1`.

Anonymous usage telemetry (extension version, DuckDB version, OS, function name, salted machine hash — **no tokens, claims, SQL, secrets, or IdP URLs**) is enabled by default. Disable via `SET quack_oauth_telemetry_enabled = false;` or `export DATAZOO_DISABLE_TELEMETRY=1`. Nothing is sent while `enable_external_access` is `false`. Policy: <https://erpl.io/telemetry>.

## License

MIT (matching the DuckDB extension template baseline).
