# Configuring Identity Providers & Validation Modes

`quack-oauth` ships built-in provider presets for common Identity Providers (IdPs). Set `quack_oauth_provider` to the preset name and set `tenant_or_realm` on the `TYPE quack_oauth_server` SECRET — the extension fills `issuer`, `jwks_uri`, and (where applicable) `introspection_endpoint` from the provider's templates. Explicit SECRET fields always win, so you can override any single URL.

Supported presets: **`keycloak`**, **`entra`**, **`google`**, **`github`**, **`okta`** (reserved — configure fields explicitly or use `generic`), and **`generic`**.

## Validation Modes

By default the preset picks the mode (`keycloak`/`entra` → `jwks`, `google` → `tokeninfo`, `github` → `github_check`). Override it at any time:

```sql
SET quack_oauth_validation_mode = 'introspect';   -- force RFC 7662
```

| `validation_mode` | What it does | Latency | Revocation | Cache behaviour |
|---|---|---|---|---|
| `jwks` *(default)* | Local JWT signature verification against the IdP's JWKS endpoint | Zero network RTT on warm cache | At token `exp` (or key rotation) | JWKS cached by `kid` with rate-limited refresh |
| `introspect` | RFC 7662 `POST` to `introspection_endpoint` with HTTP Basic | 1 HTTP RTT on cache miss | Hot-revocable (TTL-bounded) | Positive decisions cached up to token `exp`; negatives never cached |
| `tokeninfo` | Google-style opaque-token validation (numbers-as-strings, no `active` field, no Basic auth) | 1 HTTP RTT on cache miss | Hot-revocable (TTL-bounded) | Same positive-only cache as `introspect` |
| `github_check` | `POST /applications/{client_id}/token` with HTTP Basic (auto-selected by `provider = 'github'`) | 1 HTTP RTT on cache miss | Hot-revocable (TTL-bounded) | Same positive-only cache as `introspect` |

---

## Keycloak (`jwks`, default mode)

`tenant_or_realm` is the **full base URL of the realm**, since the host varies per deployment.

```sql
CREATE SECRET rs (
    TYPE quack_oauth_server,
    tenant_or_realm 'https://keycloak.example.com/realms/prod',
    audience        'my-quack-api'
);
SET quack_oauth_provider           = 'keycloak';
SET quack_oauth_server_secret_name = 'rs';
```

Resolved internally to:
- `issuer = https://keycloak.example.com/realms/prod`
- `jwks_uri = https://keycloak.example.com/realms/prod/protocol/openid-connect/certs`
- `introspection_endpoint = https://keycloak.example.com/realms/prod/protocol/openid-connect/token/introspect`

---

## Microsoft Entra ID (`jwks`)

`tenant_or_realm` is the **tenant GUID** (or `common`, `organizations`, `consumers`).

**Two things you will trip over:**

1. **Custom API + app role required.** Tokens with `scope=https://graph.microsoft.com/.default` are NOT third-party-verifiable — Entra signs them so only Graph can validate. Set up:
   `App registration → Expose an API → set Application ID URI` and
   `App registration → App roles → Create app role` (Allowed member types: **Applications**). Request tokens with `scope=api://<your-client-id>/.default` instead.
2. **v1.0 vs v2.0 audience format.** v2.0 access tokens (default for new app registrations + manifest `requestedAccessTokenVersion: 2`) carry `aud = <client-id-GUID>` — bare GUID, no `api://` prefix. v1.0 tokens carry `aud = api://<client-id-GUID>`. The `audience` field on the SECRET must match exactly whatever the token contains.

For v2.0 tokens (recommended):

```sql
CREATE SECRET rs (
    TYPE quack_oauth_server,
    tenant_or_realm '12345678-1234-1234-1234-123456789abc',
    audience        '22222222-2222-2222-2222-222222222222'    -- bare client_id
);
SET quack_oauth_provider           = 'entra';
SET quack_oauth_server_secret_name = 'rs';
```

For v1.0 tokens, override `issuer` as well (the preset assumes v2.0):

```sql
CREATE SECRET rs (
    TYPE quack_oauth_server,
    tenant_or_realm '12345678-1234-1234-1234-123456789abc',
    audience        'api://22222222-2222-2222-2222-222222222222',  -- with api:// prefix
    issuer          'https://sts.windows.net/12345678-1234-1234-1234-123456789abc/'
);
```

The v2.0 preset resolves internally to:
- `issuer = https://login.microsoftonline.com/<tenant>/v2.0`
- `jwks_uri = https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys`

**App-only flows (`client_credentials`) populate `roles`, not `scope`.** The principal keeps the two apart: `roles` holds the token's `roles` claim, and `scopes` holds `scope` (space-split) and `scp`. The policy table's `any_scope` predicate matches either list, so rules for service-to-service callers name the role:

```sql
INSERT INTO main.policies VALUES
    (10, NULL, ['quack.access'], ['Attach', 'Scan'], NULL, NULL, true);
    --        ^ the role's `value` from the App roles definition
```

---

## Google (`tokeninfo`, opaque tokens)

Google access tokens are **opaque** (not JWTs). The preset routes validation through Google's `tokeninfo` endpoint. `tenant_or_realm` is unused; omit it.

```sql
CREATE SECRET rs (
    TYPE quack_oauth_server,
    audience '1234567890-abc123.apps.googleusercontent.com'
);
SET quack_oauth_provider           = 'google';
SET quack_oauth_validation_mode    = 'tokeninfo';
SET quack_oauth_server_secret_name = 'rs';
```

Resolved internally to:
- `introspection_endpoint = https://oauth2.googleapis.com/tokeninfo`

---

## GitHub (`github_check`, opaque tokens)

GitHub access tokens are **opaque** and validated against `/applications/{client_id}/token` with the App's credentials as HTTP Basic. `tenant_or_realm` is the **App's `client_id`**.

```sql
CREATE SECRET rs (
    TYPE quack_oauth_server,
    tenant_or_realm           'Iv1.abc123...',           -- GitHub App client_id
    introspect_client_secret  '<github-app-client-secret>',
    audience                  'my-quack-api'
);
SET quack_oauth_provider           = 'github';
SET quack_oauth_server_secret_name = 'rs';
-- Auto-selects validation_mode = 'github_check' and fills introspect_client_id
-- from tenant_or_realm.
```

---

## Generic (no preset)

For any IdP without a built-in preset (Auth0, Cognito, Okta, custom OIDC), set `provider = 'generic'` and configure every URL on the SECRET explicitly:

```sql
CREATE SECRET rs (
    TYPE quack_oauth_server,
    issuer                   'https://idp.example.com/',
    jwks_uri                 'https://idp.example.com/.well-known/jwks.json',
    introspection_endpoint   'https://idp.example.com/oauth2/introspect',
    introspect_client_id     'my-rs',
    introspect_client_secret 'shh',
    audience                 'my-quack-api'
);
SET quack_oauth_provider           = 'generic';
SET quack_oauth_server_secret_name = 'rs';
```

---

## See Also

- [Authorization & SQL Policies](authorization-policies.md)
- [OAuth Security Principles & Architecture](../background/01-oauth-security-principles.md)
- [API Reference](../../API_REFERENCE.md)
