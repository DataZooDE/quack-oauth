# Authorization & SQL Policy Tables

Authorization runs **after** authentication. The verified principal (`subject`, `issuer`, `scopes`, `roles`, `exp`) is paired with an **action**, **objects**, and **columns** parsed from the SQL statement by DuckDB's own parser — zero regex sniffing — and evaluated against either the default scope policy or your SQL `policy_table`.

---

## Actions

| Action | Triggered by |
|---|---|
| `Attach` | `ATTACH 'quack:…' AS …` (any other path is unsafe: DuckDB opens or creates that file) |
| `Scan` *(default for reads)* | `SELECT`, `WITH`, `EXPLAIN` (inner statement checked; `EXPLAIN ANALYZE` is unsafe), `SHOW TABLES`, `DESCRIBE`, `RELATION` (`SHOW <name>` is unsafe: it returns the value of a setting) |
| `Insert` | `INSERT INTO …` |
| `Update` | `UPDATE … SET …` |
| `Delete` | `DELETE FROM …` |
| `Ddl` | `CREATE`, `DROP`, `ALTER`, `TRANSACTION`, `DETACH` (`CREATE FUNCTION`/`MACRO`, `LOAD`, and `INSTALL` are always unsafe) |
| `CopyTo` | `COPY <t> TO '…'` |
| `CopyFrom` | `COPY <t> FROM '…'` |
| `Pragma` | Only `PRAGMA version` and `SET threads=4` (global compatibility exception); every other `PRAGMA`/`SET`, every `RESET`, and any `quack_oauth_*` setting is unsafe |
| `ServeAdmin` | `PRAGMA quack_serve` / `quack_stop` / `quack_restart` |

## What the SQL AST Inspector Collects

- **`objects`** — schema-qualified tables/views touched by the statement (`main.audit`, `main.trips_enriched`). A name with a database (`db.schema.table`, or `db.table` if there is a database `db`, also `memory` and `temp`) is unsafe. Only `information_schema.tables` is exempt; other system views are marked unsafe (settings, variables, prepared statements, logs). Subqueries, CTEs, and JOINs are walked recursively; a statement with more than 1000 nested levels is unsafe. The new name of a renamed table and the target of a foreign key are objects too.
- **`objects`, `schema:` / `catalog:` entries** — `CREATE SCHEMA` reports `schema:<name>` and `DETACH` reports `catalog:<name>`. User tables named like DuckDB system views (`tables`, `columns`, `views`, `duckdb_*`, `sqlite_*`, …) are reserved and treated as unsafe.
- **`objects`, `fn:` entries** — table functions (`read_csv`, `read_parquet`, `glob`, `postgres_query`, …) surface under the reserved `fn:<name>` namespace so default-deny covers them. Only `duckdb_tables()` and `duckdb_columns()` are exempt; unnamed table functions deny the whole request. Functions that run SQL text or read a table that a string names (`query`, `query_table`, `json_execute_serialized_sql`, `json_serialize_plan`, `histogram('t', col)`, `histogram_values`, `pragma_storage_info`, `duckdb_table_sample`, `create_external_resource`, `destroy_external_resource`) are always unsafe.
- **`objects`, CTE aliases** — CTE bodies are walked, but bare CTE aliases are not emitted as objects (`WITH c AS (SELECT * FROM t) SELECT * FROM c` gates `main.t` alone). An explicit `main.c` still gates.
- **`columns`** — unqualified names of the columns that the statement reads. `*` stands for all columns: `SELECT *` (except from subqueries, CTEs and `VALUES`, whose own columns are reported), `COLUMNS(…)`, `SUMMARIZE`, `COPY t TO`, `#2`, a whole row (`SELECT u FROM users u`), `users AS t(a, b)`, `NATURAL JOIN`, and `MERGE … THEN UPDATE` without `SET`. Columns that `INSERT` or `UPDATE … SET` writes are not reported.

### Parse-Only Trust Boundary

The inspector uses a parse-only trust boundary:

- The inspector does not look into views and macros. A view is an object of its own and a table macro is `fn:<name>`; the tables they read are not reported. A call of a scalar macro or an extension's scalar function is not reported at all, so everyone with any read grant can call it; only the scalar functions `quack_*` (they return the server's own tokens), `getenv`, `getvariable`, `current_setting`, `write_log` and those that use a sequence are always unsafe. Create a view or macro over a restricted table only if everyone who can read or call it may see the result.
- A schema with the same name as a database cannot be used: `name.table` is denied, because DuckDB may read it as the table of the database.
- Column names are compared as they are written; nothing is bound to a table. A name in one table counts for every table of the statement, and a table alias that is equal to the name of a `STRUCT` column or of one of its fields hides that column (`SELECT info.k FROM users info`). To keep a column from someone for certain, grant a view without it (Level 6).
- Identifier folding in inspection and policy matching is ASCII-only; policies using non-ASCII identifiers need separate controls.
- Catalog metadata allowed by `information_schema.tables`, `duckdb_tables()`, and `duckdb_columns()` includes table names, comments, `CREATE TABLE` SQL with its checks, column defaults, and estimated row counts of all tables. No rule can deny it: a statement that reads a granted table can read this metadata too. Tenants that must not share it need DuckDB processes of their own.
- The only approved `SET` control is `SET threads=4`; DuckDB can apply it globally when no scope is written, so reserve this `Pragma` grant for trusted principals.
- Names that DuckDB would bind as a replacement-scan file read (`main.csv`, `"s3://bucket/key".parquet`, or any part containing `/`, `\`, or `:`) are denied by the inspector, but its suffix list is best-effort. As a backstop, disable replacement scans on the serving connection (`ClientConfig::use_replacement_scans = false`) when tenants must never read files through table names.

Inspect any statement locally without executing it or consulting a policy:

```sql
SELECT action, objects, columns, unsafe, error
FROM quack_oauth_inspect_sql('SELECT ssn FROM people, read_csv(''x.csv'')');
-- Scan | [main.people, fn:read_csv] | [ssn] | false | NULL
```

---

## Two Policy Layers

1. **Default scope-based policy** — applied when `policy_table` is **not** set on the active `quack_oauth_server` SECRET:

   | Scope or role on JWT | Allowed actions |
   |---|---|
   | `quack:read` | `Attach`, `Scan` |
   | `quack:write` | `Attach`, `Scan`, `Insert`, `Update`, `Delete`, `CopyTo`, `CopyFrom` |
   | anything else | denied |
   | `Ddl` / `Pragma` / `ServeAdmin` | **always denied** |

2. **SQL-table policy (recommended for production)** — set `policy_table` on the SECRET to a qualified table name (e.g. `auth.policies`). Rules are hot-reloaded on every call.

---

## SQL Policy Table Schema

```sql
CREATE SCHEMA auth;
CREATE TABLE auth.policies (
    priority       INTEGER NOT NULL, -- ascending; lower = earlier
    subject        VARCHAR,          -- NULL = match any subject
    any_scope      VARCHAR[],        -- NULL/empty = match any scope or role set
    actions        VARCHAR[],        -- NULL/empty = match any action
    object_pattern VARCHAR,          -- NULL = match any object; glob: 'main.*'
    column_pattern VARCHAR,          -- NULL = match any column; glob: 'pii_*'
    allow          BOOLEAN NOT NULL  -- true = allow, false = deny
);
```

Keep this table and the audit table in a schema that no write rule covers: whoever can write the policy table decides about every request, and a rule for `main.*` covers every table in `main`.

`object_pattern` and `column_pattern` are optional (legacy 5-column tables still load cleanly as NULL = match any).

A rule matches a `(principal, action, object, column)` cell when every non-empty condition matches:
- `subject` — exact match against `sub` (NULL = any).
- `any_scope` — principal holds at least one listed value in `scopes` (`scope`, `scp`) or `roles` (`roles` claim).
- `actions` — request action is in the list (`Attach`, `Scan`, `Insert`, `Update`, `Delete`, `Ddl`, `Pragma`, `CopyTo`, `CopyFrom`, `ServeAdmin`). Unknown names fail closed.
- `object_pattern` — case-insensitive glob (`*` wildcard only).
- `column_pattern` — case-insensitive glob (`*` wildcard only). The column `*` (all columns) matches an allow rule only with `column_pattern = '*'` or NULL, and it matches every deny rule with a column pattern.

Rules evaluate in ascending `priority` order; **first match wins per cell**. Of rules with the same priority, deny comes first. Every `(object × column)` cell touched by the request must evaluate to allow.

---

## Policy Levels 0–8

### Level 0 — no policy table (default scopes)

Omit `policy_table` on the server SECRET. `quack:read` allows reads; `quack:write` adds writes; admin actions always deny.

### Level 1 — one scope, blanket allow

```sql
INSERT INTO auth.policies VALUES
    (10, NULL, ['analyst'], ['Attach', 'Scan'], NULL, NULL, true);
```

### Level 2 — per-table read split

```sql
INSERT INTO auth.policies VALUES
    (10, NULL, ['analyst'],    ['Attach', 'Scan'], 'main.trips_*', NULL, true),
    (20, NULL, ['audit:read'], ['Attach', 'Scan'], 'auth.audit',   NULL, true);
```

### Level 3 — read vs write split with fine-grained DML

```sql
INSERT INTO auth.policies VALUES
    (10, NULL, ['analyst'],       ['Scan'],            'main.*',         NULL, true),
    (20, NULL, ['etl:load'],      ['Insert'],          'main.staging.*', NULL, true),
    (30, NULL, ['etl:transform'], ['Update','Delete'], 'main.staging.*', NULL, true),
    (40, NULL, ['db:admin'],      ['Ddl'],             NULL,             NULL, true);
```

### Level 4 — per-subject override

```sql
INSERT INTO auth.policies VALUES
    ( 1, '108273490231', NULL, ['Attach','Scan','Insert','Update','Delete','Ddl'],
         NULL, NULL, true),
    (10, NULL, ['analyst'], ['Attach','Scan'], 'main.*', NULL, true);
```

### Level 5 — column-level PII protection

```sql
INSERT INTO auth.policies VALUES
    ( 5, NULL, ['pii:read'], ['Scan'], 'main.users', 'ssn',   true),
    ( 6, NULL, ['pii:read'], ['Scan'], 'main.users', 'email', true),
    ( 7, NULL, ['pii:read'], ['Scan'], 'main.users', 'dob',   true),
    (20, NULL, ['analyst'],  ['Scan'], 'main.users', 'ssn',   false),
    (21, NULL, ['analyst'],  ['Scan'], 'main.users', 'email', false),
    (22, NULL, ['analyst'],  ['Scan'], 'main.users', 'dob',   false),
    (30, NULL, ['analyst'],  ['Scan'], 'main.users', NULL,    true);
```

`SELECT id, name FROM main.users` succeeds for analysts. `SELECT id, email FROM main.users` requires `pii:read`. `SELECT * FROM main.users` denies, also with `pii:read`, unless an earlier rule grants `column_pattern = '*'`.

### Level 6 — row-level filtering via operator-defined views

`quack-oauth` does not rewrite queries. Define views and target them in `object_pattern`:

```sql
CREATE VIEW main.users_safe AS
  SELECT id, name, signup_at FROM main.users WHERE is_active;

CREATE VIEW main.audit_recent AS
  SELECT * FROM auth.audit WHERE timestamp_unix_s > epoch(now()) - 86400;

INSERT INTO auth.policies VALUES
    (10, NULL, ['analyst'],     ['Scan'], 'main.users_safe',  NULL, true),
    (11, NULL, ['ops'],         ['Scan'], 'main.audit_recent', NULL, true),
    (12, NULL, ['audit:admin'], ['Scan'], 'auth.audit',        NULL, true);
```

### Level 7 — subject deny-list overlay

```sql
INSERT INTO auth.policies VALUES
    ( 1, '108273490231', NULL, ['Insert','Update','Delete','Ddl'], NULL, NULL, false),
    ( 2, '108273490299', NULL, ['Insert','Update','Delete','Ddl'], NULL, NULL, false),
    (10, NULL, ['etl:writer'], ['Insert','Update','Delete'], 'main.staging.*',
         NULL, true);
```

### Level 8 — gating table functions (`fn:`)

Table functions (`read_parquet`, `read_csv`, `postgres_query`, `duckdb_secrets`) are not base tables and are gated under `fn:<name>`:

```sql
INSERT INTO auth.policies VALUES
    (10, NULL, ['analyst'], ['Scan'], 'main.*',          NULL, true),
    (11, NULL, ['analyst'], ['Scan'], 'fn:read_parquet', NULL, true),
    (12, NULL, ['analyst'], ['Scan'], 'fn:read_csv',     NULL, true);
```

Avoid broad `fn:*` grants; `fn:postgres_query` and `fn:duckdb_secrets` should stay denied on shared serving connections. Only `duckdb_tables()`, `duckdb_columns()`, and `information_schema.tables` are exempt. Use `quack_oauth_inspect_sql()` when diagnosing a denied query:

```sql
SELECT objects FROM quack_oauth_inspect_sql('SELECT * FROM t, read_csv(''x.csv'')');
-- [main.t, fn:read_csv]
```

### Migration from the 5-column schema

Existing 5-column tables work unchanged. Add the columns when ready:

```sql
ALTER TABLE auth.policies ADD COLUMN object_pattern VARCHAR;
ALTER TABLE auth.policies ADD COLUMN column_pattern VARCHAR;
```

### Open default + explicit denies

```sql
SET quack_oauth_policy_default = 'allow';

INSERT INTO auth.policies VALUES
    (10, NULL, NULL, ['ServeAdmin'], NULL, NULL, false),
    (20, NULL, NULL, ['CopyFrom'],   NULL, NULL, false);
```

Use `quack_oauth_policy_default = 'allow'` only when every validated principal is already trusted.

### Time-bounded grants (rolling)

`policy_table` is a standard SQL table. Add an `expires_at TIMESTAMP` column and schedule cleanup externally:

```sql
DELETE FROM auth.policies
WHERE subject = 'temp-contractor'
  AND priority = 50
  AND expires_at < now();
```

---

## Hot Reload, Fail-Closed & Audit Sinks

- **Hot reload:** every call re-reads `policy_table` once per chunk — `INSERT` / `UPDATE` / `DELETE` take effect on the next request without restarting.
- **Fail-closed:** if `policy_table` is configured and fails to load (missing table, bad schema, unknown action name), every request denies (`policy_table load failed` / `authz:policy_load_failed`).
- **Principal expiry:** session-bound `quack_oauth_check_authorization` re-checks `principal.exp` on every call.
- **Unparseable or unsafe SQL:** fails closed with `parse_error` / `authz:parse_error` before policy evaluation (`quack_oauth_policy_default = 'allow'` never overrides it). Parser details stay out of wire responses; inspect locally with `quack_oauth_inspect_sql()`.

Three audit sinks record every decision (bearer tokens redacted to `sha256[:8]`):

```sql
-- 1. In-memory ring buffer (last 64 events, connection-local)
SELECT * FROM quack_oauth_audit_log() ORDER BY timestamp_unix_s DESC LIMIT 10;

-- 2. Persistent SQL table (set `audit_table` on the server SECRET)
SELECT * FROM auth.audit ORDER BY timestamp_unix_s DESC LIMIT 100;

-- 3. DuckDB logger: WARNING for denies, INFO for allows
CALL enable_logging();
SET logging_level = 'INFO';

-- One-shot health snapshot
SELECT * FROM quack_oauth_diagnose();
```

---

## See Also

- [Identity Providers & Validation Modes](providers.md)
- [Session Isolation & Native Host Migration](../SESSION_ISOLATION.md)
- [OAuth Security Principles & Architecture](../background/01-oauth-security-principles.md)
- [API Reference](../../API_REFERENCE.md)
