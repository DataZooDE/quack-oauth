# Background, Principles & Architecture

This directory explains the **concepts, threat models, and trade-offs** behind `quack-oauth`, separate from step-by-step setup and API lookup.

## Reading Threads

| Thread | Purpose | Start Here |
|---|---|---|
| **Setup & Reference** | Copy-pasteable SQL, provider presets, function/setting signatures, arc42 design | [README.md](../../README.md) · [API_REFERENCE.md](../../API_REFERENCE.md) · [architecture.md](../../architecture.md) |
| **Background & Security Principles** | First-principles reasoning: *why* each check exists, what it stops, and where its boundaries are | [01 OAuth Security Principles & Architecture](01-oauth-security-principles.md) |

## Essays

1. **[01 OAuth Security Principles & Architecture](01-oauth-security-principles.md)** — AuthN vs. AuthZ split, JWT/JWKS verification & algorithm-confusion defense, key-rotation caching & DoS resistance, OAuth2 token acquisition flows & `SecretManager` redaction, session binding & plaintext guard, SQL policy semantics, and defeating the confused deputy in multi-hop `quack-mesh` deployments.

## Related Reading

- [`quack-mesh` — Security & Trust Principles](https://github.com/DataZooDE/quack-mesh/blob/main/docs/background/02-security-and-trust-principles.md) — how node-level TLS, Ed25519 identity, TOFU / `dns_txt` bootstrapping, and blast-radius containment pair with `quack-oauth`.
