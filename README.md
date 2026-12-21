# luix-go

Lightweight, zero-bloat Go foundation toolkit for Luixtech services (Go counterpart of `luix-spring-boot`).

## Packages

- `crypto` — AES-256-GCM authenticated encryption (byte-for-byte compatible with Java `AesGcmCrypto`).
- `id` — 64-bit numeric TSID generator (bit-compatible with Java `TsidGenerator`, epoch `2020-01-01T00:00:00Z`).
- `ntfy` — Zero-dependency ntfy JSON publisher with Bearer auth, priority, tags, icon derivation, and view actions.
- `tz` — Embedded IANA time zone catalog (`time/tzdata`) and validation helpers.
- `web` — Standard `ApiError` (`{error, message}`), JSON helpers, and SPA static file + history fallback handler.
- `session` — Thin wrapper around `alexedwards/scs/v2` + `pgxstore` with 30-day sliding cookies.
- `account` — Unified `app_user` / `app_user_role` store, `AdminUserGuard`, `/open-api/accounts/*`, and `/api/users/*` REST handlers.
- `auth` — Passport OIDC (Authorization Code + PKCE S256), live session sync middleware, and role/auth guards.
- `banner` — Structured `log/slog` setup and startup banner logger.

## Local Development

```bash
go test -v -race ./...
```

## Publishing

Push a semantic version tag to publish:

```bash
git tag v0.1.0
git push origin v0.1.0
```
