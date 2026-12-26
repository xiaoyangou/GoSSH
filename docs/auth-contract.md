# Authentication and OAuth contract

This package provides one administrator identity and separately scoped OAuth clients. SSH secrets are handled by the application's encrypted host store and never by the OAuth server. All public endpoints derive their origin and resource identifier from the configured `public_url`, never request forwarding headers.

## Initialization and web sessions

Initialize with the local `cloudssh init` command and a protected password file. There is no fixed password and browser registration is disabled by default. An integrator may explicitly pass a high-entropy `auth.Config.SetupToken` to enable `POST /api/auth/setup`; this is one-time initialization, not an account-reset route. Keep the bootstrap token in a mode-0600 file and delete it after use. The standard production CLI does not need this mode.

Passwords use Argon2id, unique 128-bit salts, 12 MiB memory, three iterations and one lane by default. Only one password hash runs at a time. This budget is a deliberate memory tradeoff for the 50 MB service target, below the commonly recommended higher-memory settings for general-purpose web accounts. Use a long unique password; the package permits increasing memory up to 256 MiB when deployment budget permits. Login is limited to eight attempts per source IP per minute, setup to five. The limiter trusts `RemoteAddr`, not arbitrary `X-Forwarded-For`, and caps its map at 1,024 entries. Authentication concurrency is bounded separately from source IP.

Session cookies are `__Host-cloudssh`, Secure, HttpOnly, SameSite=Lax, path `/`, without Domain. The explicit HTTP loopback development exception uses `cloudssh_dev`. Production requires HTTPS, either native or behind the configured trusted reverse proxy. New browser sessions default to 90 days for HTTPS and 12 hours for development HTTP on loopback. Set `web_session_hours` to 0 for automatic defaults, 1–2160 for HTTPS or 1–12 for development HTTP. Expiration is fixed at login and existing sessions keep their recorded deadline. Each server allows up to 32 active sessions. Tokens are stored as SHA-256 digests. CSRF secrets are stored only in the private database and returned by `/api/auth/me`; they must stay in page memory and must not be written to localStorage or a service-worker cache.

| Endpoint | Contract |
|---|---|
| GET `/api/auth/status` | `{initialized, setup_enabled}`; no credentials |
| POST `/api/auth/setup` | `{password, setup_token}`; only when an explicit bootstrap token is configured |
| POST `/api/auth/login` | `{password}`; username is always `admin` |
| POST `/api/hosts/{id}/credential/reveal` | Web administrator only. A JSON body selects one `kind`, either `password` or `private_key`. Returns one `value` string, empty if absent. No private key passphrase. Requires the same origin and a valid CSRF token. Response uses `Cache-Control: no-store`. |
| GET `/api/auth/me` | `{authenticated, username, csrf_token, principal}` |
| POST `/api/auth/logout` | Revokes the current session, deletes cookie, returns 204 |
| POST `/api/auth/revoke-sessions` | Revokes all other web sessions, returns 204 |

Login/setup require an exact same-origin `Origin` or same-origin `Referer`. Other authenticated mutations additionally require `X-CSRF-Token`. Read requests reject an explicitly mismatched Origin/Referer. There is no CORS grant. Web cookies cannot authenticate MCP, and OAuth bearer tokens cannot authenticate administrator routes.

`Principal.ID` is `web:<session SHA256 digest>` for web sessions and `oauth:<client_id>` for MCP. The web ID distinguishes devices/logins while remaining stable for the life of one cookie. The frontend may use a separate writer suffix to distinguish tabs. `Admin` determines web administrative authority, not the literal ID. `Principal.FamilyID` is internal and omitted from JSON. File operations use `CapabilityOwner(principal)`, which produces `oauth:<client_id>:family:<family_id>`; `OwnerActive`/`OwnerAllowed` validate that family, its expiry and revocation as well as current client scope/host policy. Normal refresh preserves the family and capability ownership. Family revocation, refresh replay and password reset invalidate previously issued file capabilities. Shell/job ownership deliberately keeps the stable client ID so reauthentication can resume independently submitted work. These helpers do not replace bearer-token validation or a file capability's own expiration and revocation.

## OAuth endpoints and flow

The implementation is an opaque-token authorization server using Go `crypto/rand`, SHA-256 and constant-time comparisons. It does not implement custom cryptographic primitives. PKCE is mandatory even for confidential clients. The authorization-code flow is supported; implicit, password and client-credentials grants are intentionally not offered.

1. Discover `/.well-known/oauth-protected-resource/mcp` (also served at `/.well-known/oauth-protected-resource`). The resource is exactly `<public_url>/mcp`.
2. Discover `/.well-known/oauth-authorization-server` for issuer, authorization, token, registration and revocation endpoints. Metadata advertises S256 and public or `client_secret_basic` clients.
3. Register through `POST /oauth/register` using RFC 7591, or create a client in the authenticated admin UI. DCR registration creates an unapproved client with **zero hosts and zero scopes**, regardless of malicious `approved`, `hosts` or `scopes` request fields.
4. Navigate to `/oauth/authorize` with `response_type=code`, `client_id`, exact `redirect_uri`, exact `resource`, `scope`, `state`, `code_challenge`, and `code_challenge_method=S256`. If necessary the login page is opened with a local `next` path.
5. The administrator explicitly selects scopes and hosts and submits a CSRF-protected consent form. All boxes start unselected. `*` means all current and future hosts and requires an explicit selection. No GET can authorize a client. Existing client limits can only be expanded through the admin management API.
   On both approval and denial a browser navigation finishes with a non-cacheable same-origin HTML page. The consent form retains its same-origin form-action restriction. A fixed script allowed by its CSP SHA-256 hash navigates to the validated callback using location.replace. A link to the same target works without JavaScript. The return page sends no referrer. Clients without navigation metadata or explicit HTML negotiation receive HTTP 303 with a Location header.
6. Exchange the five-minute, single-use code at `/oauth/token`, form-encoded, with the same `client_id`, `redirect_uri`, `resource`, and the PKCE `code_verifier` (43–128 unreserved ASCII characters). Secrets and token parameters in query strings are refused. Redirect matching is exact; HTTP is accepted only for an exact loopback callback. Successful and denied authorization redirects include the original `state` and the configured `iss`.
7. Send `Authorization: Bearer <access_token>` on every MCP HTTP request. Access tokens normally expire in 15 minutes. The server validates resource, client revocation, family revocation and current client scopes/hosts on each request. Grant reduction applies immediately to subsequent requests.
8. Refresh with `grant_type=refresh_token`, `refresh_token`, `client_id` and exact `resource`. Refresh tokens rotate on every use, with an absolute 30-day family expiry. Reuse of a consumed refresh token revokes the entire token family, including the newer access token. Optional `scope` may narrow but cannot expand the previous grant.
9. Revoke a token through `POST /oauth/revoke`. Revocation applies to the whole token family. Revoke a client through the administrator API to terminate all of its authorization. Client revocation is permanent; registering a fresh client is required to authorize again.

The private database stores token digests and grant metadata; access/refresh secrets are only returned once by their issuance endpoint. Limits are 100 clients, 256 outstanding authorization-code records, 2,048 access records, 4,096 refresh records and 256 token families. A five-minute janitor removes expired records and dynamic clients left unapproved for seven days. Large abusive refresh volumes fail closed rather than grow the database indefinitely. A local password reset clears all web sessions, codes and OAuth token families.

## Capabilities and administrative client API

| Scope | Authority |
|---|---|
| `hosts:read` | List only permitted host metadata/state |
| `exec` | Arbitrary command execution as the SSH account |
| `shell` | Persistent interactive shell as the SSH account |
| `files:read` | Read/download files on granted hosts |
| `files:write` | Write/manage/upload files on granted hosts |
| `jobs` | Query/manage jobs subject to application owner checks |
| `tunnels` | Manage SSH forwarding within application network restrictions |
| `offline_access` | Client refresh/long-lived authorization marker; grants no SSH, host, file, job or forwarding capability |

`exec` and `shell` confer the SSH account's remote authority. A file path restriction is not a boundary against a client with arbitrary shell access. The application must call `Principal.Check(scope, host_id)` for every tool and apply owner isolation where required; middleware authentication alone does not authorize a host or job. `offline_access` is advertised and accepted for ChatGPT compatibility; it does not grant any operational capability. This non-OIDC server returns rotating refresh tokens for approved authorization-code flows even if that optional scope is omitted, preserving compatibility with generic MCP clients.

`GET /api/oauth/clients` returns `{clients:[...]}` without any client secret. `POST /api/oauth/clients` accepts `{name,redirect_uris,token_endpoint_auth_method,scopes,hosts,approved}`. A confidential client's secret is returned only on creation. `PATCH /api/oauth/clients/{id}` accepts `scopes`, `hosts`, `approved`, `revoked`; absent fields are unchanged. `DELETE /api/oauth/clients/{id}` permanently revokes it. All these endpoints require a web administrator session, and writes require CSRF protection.

## Verified behavior and limits

The package's Go tests exercise real HTTP handlers and a loopback HTTP roundtrip, initialization, password hashing/concurrency, rate limiting, cookie isolation, CSRF/origin rejection, expiry/logout/reset, DCR deny-by-default, exact redirect and resource binding, PKCE downgrade/wrong-verifier rejection, code replay/concurrent redemption, scope/host enforcement, confidential-client authentication, refresh rotation/replay, token/client revocation, and consent escaping. Full application MCP/client tests are reported separately.

Client ID Metadata Documents (CIMD), OIDC, Passkey, TOTP, DPoP and PAR are not implemented or advertised. The December 2026 MCP specification recommends CIMD and retains DCR for compatibility; this implementation provides DCR and administrator preregistration. ChatGPT/Codex production authorization requires real client registration and an externally reachable trusted HTTPS origin; local tests are not evidence of a live ChatGPT authorization success. There is no separate authorization-server process.

An already authorized request can finish while a concurrent administrator revokes its client. Long-running task execution is deliberately independent of HTTP lifetime; revocation blocks subsequent controls, it does not itself kill previously authorized remote work. The application must provide explicit cancellation. Active browser sockets should re-check `OwnerActive` before accepting input so logout/expiry takes effect during a connection.

## Specifications checked during development

- MCP authorization, revision 2026-07-28: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
- RFC 7636 (PKCE): https://datatracker.ietf.org/doc/html/rfc7636
- RFC 9700 (OAuth security BCP): https://datatracker.ietf.org/doc/html/rfc9700
- RFC 9728 (protected resource metadata): https://www.rfc-editor.org/rfc/rfc9728
- RFC 8707 (resource indicators): https://www.rfc-editor.org/rfc/rfc8707
- ChatGPT custom MCP server help (`offline_access` discovery guidance): https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt

Reviewed on 2026-12-04. This is an implementation with automated negative tests, not an independent security audit or a claim of formal OAuth conformance certification.

## Issuance durability in 1.0.3

A single SQLite transaction consumes the previous grant and publishes its replacements. A failed transaction leaves the previous grant usable. A committed refresh remains single-use. A network timeout alone cannot tell a client whether a commit occurred. Avoid concurrent refresh attempts for one token family.
