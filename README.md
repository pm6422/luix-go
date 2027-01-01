# luix-go

Small Go toolkit for Luixtech services, the counterpart of [luix-spring-boot](https://github.com/pm6422/luix-spring-boot).

## Packages

- `crypto` — AES-256-GCM authenticated encryption (byte-for-byte compatible with Java `AesGcmCrypto`).
- `id` — 64-bit numeric TSID generator (bit-compatible with Java `TsidGenerator`, epoch `2020-01-01T00:00:00Z`).
- `ntfy` — Zero-dependency ntfy JSON publisher with Bearer auth, priority, tags, icon derivation, and view actions.
- `tz` — Embedded IANA time zone catalog (`time/tzdata`) and validation helpers.
- `web` — Standard `ApiError` (`{error, message}`), errors for the user (`Invalid`, `NotFound`, `Conflict`, `Fail`) with `WriteFailure`, JSON helpers, `Origin`, `SecurityHeaders`, and SPA static file + history fallback handler, plus adaptive `Secure` cookie and `no-store` middleware, and `Serve`, which runs the HTTP server and lets open requests finish when it stops.
- `env` — Reads the configuration from environment variables and `.env`, and reports all problems at once.
- `postgres` — Builds the database address, opens a PostgreSQL pool that waits for a starting database, and applies its goose migrations.
- `sqlite` — Opens the SQLite database of an application (WAL, foreign keys, files readable by the owner only) and applies its goose migrations.
- `session` — Thin wrapper around `alexedwards/scs/v2` with 30-day sliding cookies, backed by `pgxstore` or any `scs.Store`.
- `account` — Unified `app_user` / `app_user_role` store, `AdminUserGuard`, and REST handlers for `/api/users/*` (`/api/users/me` is the signed-in user) and `/api/time-zones`.
- `account/sqlitestore` — SQLite implementation of the account store on `database/sql`; the application picks the driver.
- `auth` — OIDC sign-in (Authorization Code + PKCE S256), single-administrator local sign-in with rate limiting, live session sync middleware, and role/auth guards.
- `quark` — Quark cloud drive API client by file id: listing, download links, shares, file operations, and `__puus` cookie rotation.
- `banner` — Structured `log/slog` setup and startup banner logger.

## Optional Behavior

Everything below is off by default.

| Need | Setting |
|---|---|
| Limit sign-in to listed emails | `account.Properties{Admit: account.AdmitEmails(emails, account.DefaultAdminRole)}` |
| Read the settings of Passport | `auth.OIDCFromEnv(e, appURL, auth.RolesScope)` reads `OIDC_ISSUER_URI`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and `OIDC_SCOPES`, adds the scopes the application needs and sets `LazyDiscovery` |
| Limit sign-in to roles assigned at the provider | `account.Properties{Admit: account.AdmitRoles(map[string]string{"my-app:admin": account.DefaultAdminRole})}`, with the scope `auth.RolesScope` |
| Sign in without an OIDC provider | `auth.NewLocalHandler(auth.LocalConfig{Username: u, Password: p}, sm, svc)`, with `account.AdmitSubject(auth.LocalSubject(u))` as `Admit` so that earlier OIDC sessions stop working |
| Sign everyone out when the local password changes | `auth.LocalConfig{SecretKey: key}` and the `handler.RevokeStaleSessions` middleware |
| End sessions when the user signs out of another app | `<app>/api/auth/backchannel-logout` as the back-channel logout URI at the provider |
| Start while Passport is down | `auth.OIDCConfig{LazyDiscovery: true}`, optionally followed by `handler.DiscoverInBackground(ctx)` |
| Use another session store | `session.NewManager(store, cfg)` |
| Limit what a page can load | `web.StrictHeaders(web.StrictPolicy)`, or with an own policy, instead of `web.SecurityHeaders` |
| Set `Secure` on cookies for HTTPS requests only | `web.AdaptiveSecureCookieMiddleware(cookieName)`, registered before the session middleware |

With `Admit` set, it alone decides access: the first user no longer becomes admin automatically. It is checked again on every request, so removing an email and restarting revokes that user's sessions. With `AdmitRoles`, a role removed at the provider takes effect at the next sign-in; until then, existing sessions continue. Failed sign-ins redirect to `/?error=access_denied`, `/?error=account_disabled`, `/?error=provider_unavailable` or, for anything else, `/?error=authentication_failed` (`auth.OIDCConfig.FailureErrorCode`).

## Addresses

`OIDCHandler.RegisterRoutes` or `LocalHandler.RegisterRoutes` registers the addresses for signing in and out, the same in every application:

| Address | Purpose |
|---|---|
| `GET /api/auth/config` | How to sign in: `mode`, `oidcLoginUrl`, `oidcOrigin`, `rolesManaged` |
| `GET /api/auth/login` | Goes to the provider; passes on `prompt`, `theme` (`dark`, `light`, `system`) and `lang` (as `ui_locales`) |
| `POST /api/auth/login` | Signs in with the local password |
| `GET /api/auth/callback` | Redirect URI at the provider |
| `POST /api/auth/logout` | Signs out |
| `POST /api/auth/backchannel-logout` | Back-channel logout URI at the provider |
| `GET /api/users/me` | The signed-in user; 401 for a guest |
| `PATCH /api/users/me` | Saves the display preferences that are in the body |
| `GET /api/time-zones` | Time zones to choose from: `id`, `label`, `offset` |

## Local Development

```bash
go test -v -race ./...
TEST_DATABASE_URL=postgres://postgres:test@localhost:5432/postgres go test ./postgres   # with an empty database
```

## Publishing

Push a semantic version tag to publish:

```bash
git tag v0.1.0
git push origin v0.1.0
```

## License

[Apache License 2.0](LICENSE)
