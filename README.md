# MCP Auth Proxy

![Secure your MCP server with OAuth 2.1 — in a minute](./mcp-auth-proxy.svg)

> If you found value here, please consider starring.

## Overview

- **Drop-in OAuth 2.1/OIDC gateway for MCP servers — put it in front, no code changes.**
- **Your IdP, your choice**: Google, GitHub, or any OIDC provider — e.g. Okta, Auth0, Azure AD, Keycloak — plus optional password.
- **Flexible user matching**: Support exact matching and glob patterns for user authorization (e.g., `*@company.com`)
- **Publish local MCP servers safely**: Supports all stdio, SSE, and HTTP transports. For stdio, traffic is converted to `/mcp`. For SSE/HTTP, it's proxied as-is. Of course, with authentication.
- **Verified across major MCP clients**: Claude, Claude Code, ChatGPT, GitHub Copilot, Cursor, etc. — the proxy smooths client-specific quirks for consistent auth.

---

📖 **For detailed usage, configuration, and examples, see the [Documentation](https://sigbit.github.io/mcp-auth-proxy/)**

## Virtual-Computing fork

This fork of [sigbit/mcp-auth-proxy](https://github.com/sigbit/mcp-auth-proxy) adds outbound PKCE towards the OIDC provider, `OIDC_PROMPT`, and the hardening options below. Every option is an environment variable with an equivalent flag; unless noted otherwise the default keeps upstream behaviour.

| Variable (flag) | Default | Effect |
| --- | --- | --- |
| `OIDC_PROMPT` (`--oidc-prompt`) | empty | Value for the OIDC `prompt` parameter, e.g. `login` to force the IdP to show its login (and MFA) every time. |
| `PASSWORD_MET_OIDC` (`--password-with-oidc`) | `false` | **Changed default.** As soon as an external login provider (OIDC, Google or GitHub) is active, `PASSWORD` and `PASSWORD_HASH` are ignored and a warning is logged at startup. Set to `1` to keep password login next to the provider. |
| `PASSWORD_RATE_LIMIT` (`--password-rate-limit`) | `5` | Failed password logins allowed per client IP per minute. Further attempts get `429` with `Retry-After` and never reach bcrypt. `0` disables the limit. |
| `ACCESS_TOKEN_TTL` (`--access-token-ttl`) | `24h` | Lifetime of access tokens. Go duration (`1h`, `90m`) or whole days (`7d`). |
| `REFRESH_TOKEN_TTL` (`--refresh-token-ttl`) | `30d` | Lifetime of refresh tokens. Every refresh starts it again. |
| `TOKENS_GELDIG_VANAF` (`--tokens-valid-from`) | empty | RFC 3339 time, e.g. `2026-09-25T14:00:00Z`. Logins before this moment are refused: their browser sessions have to log in again, access tokens get `401`, refresh tokens and authorization codes `invalid_grant`. |
| `SESSION_TTL` (`--session-ttl`) | `12h` | **New limit.** How long a browser login stays usable, counted from the login. Go duration or whole days. See [Browser sessions](#browser-sessions). |
| `PASSTHROUGH_ROUTES` (`--passthrough-routes`) | empty | Comma-separated `prefix=target` pairs, e.g. `/upload/=http://127.0.0.1:8082`, proxied **without authentication**. |
| `PASSTHROUGH_MAX_BODY` (`--passthrough-max-body`) | `12MB` | Request-body limit on passthrough routes (bytes, or `KB`/`MB`/`GB`, powers of 1024). Larger bodies get `413`. |

### Password next to OIDC

A shared password next to OIDC lets anyone who knows it skip the IdP, its MFA and the allowlist, and it is easily forgotten once OIDC is set up. The fork therefore switches password login off when a provider is active. A half-configured OIDC (`OIDC_CONFIGURATION_URL` without client id or secret) does not count as active; the proxy logs a warning and the password stays the only login.

Once password login is off, a browser session that logged in with the password has to log in again, and grants obtained with the password are refused at their next refresh or code exchange. Switching to OIDC therefore ends existing password access within `ACCESS_TOKEN_TTL`.

### Rate limit and client IP

The limit uses the client IP as gin sees it: `X-Forwarded-For` is only honoured when the direct peer is in `TRUSTED_PROXIES`. Behind a reverse proxy such as Traefik, put its network in `TRUSTED_PROXIES`; otherwise every client shares the reverse proxy's IP and one bucket. Behind Cloudflare, also make the reverse proxy trust Cloudflare's ranges for `X-Forwarded-For`, or the limit is applied per Cloudflare edge address. IPv6 clients are grouped per /64.

### Ending access

Access tokens are self-contained JWTs, so the proxy normally only checks signature, issuer and audience. The fork adds:

- **Allowlist re-check.** The login method is stored in the browser session and in the token (`auth_provider` claim). On every authorization, code exchange and refresh, OIDC users must still match `OIDC_ALLOWED_USERS` or `OIDC_ALLOWED_USERS_GLOB`, password logins need password login to be enabled, and logins through a provider that is no longer configured are refused. Removing a user from the allowlist and restarting therefore ends their access within `ACCESS_TOKEN_TTL`, and their browser session can no longer authorize a client. Rules in `OIDC_ALLOWED_ATTRIBUTES(_GLOB)` cannot be re-checked because their claims are not kept.
- **Revoke everything: `TOKENS_GELDIG_VANAF`.** Set it to the current UTC time and restart: every client and every browser session has to log in again, immediately. The signing key and the registered OAuth clients stay, so connectors reconnect without being re-added. The cut-off is compared with the time of the login itself: the tokens carry it as `iat`, and neither a refresh nor a new authorization from the same browser session changes it. A value in the future refuses all logins until then (the authorization page answers `403`); the proxy logs a warning.

A short `ACCESS_TOKEN_TTL` (for example `1h`) makes allowlist changes take effect sooner.

### Browser sessions

The login page stores the login in a signed session cookie; the OAuth authorization page uses it, so a connector can be (re)authorized without logging in again. Upstream only checked that the cookie said "logged in", and the cookie codec accepted it for 30 days, renewed on every authorization. A cookie kept from before a revocation therefore authorized new clients without a login, and their tokens passed `TOKENS_GELDIG_VANAF` because they were new.

The fork records the login time and method in the session. The authorization page refuses a session, forgets its login and sends the browser to the login page when

- it has no login time (sessions from before this version: everyone logs in once more after the upgrade),
- the login is older than `SESSION_TTL`,
- the login predates `TOKENS_GELDIG_VANAF`,
- the allowlist re-check above fails.

The cookie codec also refuses cookies older than `SESSION_TTL`. The browser keeps the cookie for 10 minutes after its last use, as upstream (shorter if `SESSION_TTL` is shorter); `SESSION_TTL` is the hard limit, also for a cookie copied out of the browser.

### Connection timeouts

Every HTTP server of the proxy has a `ReadHeaderTimeout` of 10 seconds, so a client that sends its request headers slowly (slowloris) is disconnected, and an `IdleTimeout` of 2 minutes for keep-alive connections. There is no overall read or write timeout: MCP responses stream over SSE and passthrough uploads may take long.

### Passthrough routes

Requests whose path starts with a passthrough prefix bypass the session, the token check and the request log (upload links carry their token in the path) and go to the target, which must do its own authorization. The path is forwarded unchanged, so the target serves the same prefix. Guard rails:

- the target must be a loopback address (`127.0.0.0/8`, `[::1]` or `localhost`); anything else is refused at startup
- a prefix must be a directory of its own (`/upload/`, not `/upload` or `/`) and must not overlap `/.auth/`, `/.idp/`, `/.well-known/` or `/healthz`; paths with `.` or `..` segments get `400`
- `Authorization`, `Proxy-Authorization` and `Cookie` are not forwarded; `X-Forwarded-For`, `-Host` and `-Proto` are set, and incoming `X-Forwarded-*` headers are only kept from `TRUSTED_PROXIES`
- with several routes the longest matching prefix wins

### Stdio backend

- **Instructions.** The `instructions` from the backend's initialize response are passed on in the proxy's own initialize response. Upstream dropped them, so clients never saw them.
- **Tools are passed through as they are.** `tools/list` and `tools/call` go to the backend on every request and its JSON comes back unchanged. Upstream listed the tools once at startup and answered from mcp-go's copy, which dropped a tool's `title` and schema keywords mcp-go does not model, added `"required": []` to every schema, and kept the list of the startup moment. The proxy advertises the `tools` capability without `listChanged`: it runs stateless and cannot pass `notifications/tools/list_changed` on, so a client sees a changed list the next time it lists the tools (claude.ai does so when it connects). Prompts and resources are still read once at startup, as upstream.
- **Graceful stop.** The proxy stops on `SIGINT` and on `SIGTERM` (upstream only handled `SIGINT`; on `SIGTERM` the Go runtime exited at once). It drains in-flight HTTP requests and stops the backend in the order of the MCP stdio transport: close its stdin, send `SIGTERM` after 5 seconds if it is still running, kill it after 10 seconds. Tool calls that are still running get their answer; upstream killed the backend immediately. `docker stop` kills the container after 10 seconds by default, so give it a longer stop timeout (e.g. `stop_grace_period: 15s`) to let the whole order run.
- **Backend exit.** When the backend exits, also with status 0, the proxy exits with an error, so a restart policy brings both back. Upstream kept serving a dead backend after a clean exit.

## Quickstart

> Domain binding & 80/443 must be accessible from outside.

Download binary from [release](https://github.com/sigbit/mcp-auth-proxy/releases) page.

If you use stdio transport

```sh
./mcp-auth-proxy \
  --external-url https://{your-domain} \
  --tls-accept-tos \
  --password changeme \
  -- npx -y @modelcontextprotocol/server-filesystem ./
```

That's it! Your HTTP endpoint is now available at `https://{your-domain}/mcp`.

- stdio (when a command is specified): MCP endpoint is https://{your-domain}/mcp.
- SSE/HTTP (when a URL is specified): MCP endpoint uses the backend’s original path (no conversion).

> Already have certificates? Pass `--tls-cert-file` and `--tls-key-file` instead of `--tls-accept-tos`.

## Why not MCP Gateway?

mcp-auth-proxy: **A lightweight proxy that adds authentication to any MCP server** (optional stdio→HTTP(S) conversion)  
MCP Gateway: **A hub to orchestrate multiple MCP servers** (aggregation, catalog integration)

### When to choose `mcp-auth-proxy`

- **You just need to add auth to one or a few MCPs** (enforce OAuth/OIDC/password-only)
- **Catalog integration and aggregation aren’t needed** (e.g., self-hosted or independently managed MCP deployments)

### When to choose MCP Gateway

- **You need to manage multiple MCPs centrally** (aggregation, policies/permissions, auditing, centralized logging)
- **You want catalog integration and aggregation**

_Note_: They are not mutually exclusive. You can **put `mcp-auth-proxy` in front of a Gateway's public endpoint to enforce authentication** if the Gateway itself doesn't handle it.

**TL;DR:** Orchestrate many → Gateway / Expose safely & quickly → mcp-auth-proxy

## Verified MCP Client

| MCP Client        | Status | Notes                                            |
| ----------------- | ------ | ------------------------------------------------ |
| Claude - Web      | ✅     |                                                  |
| Claude - Desktop  | ✅     |                                                  |
| Claude Code       | ✅     |                                                  |
| ChatGPT - Web     | ✅     | Need to implement `search` and `fetch` tools.(1) |
| ChatGPT - Desktop | ✅     | Need to implement `search` and `fetch` tools.(1) |
| GitHub Copilot    | ✅     |                                                  |
| Cursor            | ✅     |                                                  |

- \*1: https://platform.openai.com/docs/mcp
