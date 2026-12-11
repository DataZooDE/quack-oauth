# Changelog

## Unreleased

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

### Fixed

- A token issued in the future (`iat`, or `nbf`, beyond `clock_skew_s`) is reported as not
  valid yet instead of expired: `VerifyResult::NotYetValid` / GW-A014 "the token is not
  valid yet (issued in the future)", whose fix text says the clocks of the gateway host
  and the identity provider differ by more than `clock_skew_s` and to sync them (NTP).
  Expired tokens keep GW-A003 "the token has expired".
