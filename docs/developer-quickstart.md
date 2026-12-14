# Developer Quickstart

Use Node.js 22.23.5 to match CI and the container. The development dependencies need Node.js 20.19+, 22.13+ or 24+. `package.json` declares `^20.19.0 || ^22.13.0 || ^24.0.0` and stops at 24.x on purpose: Vercel takes the Node version for the build and the deployed functions from `engines.node`, overriding the project setting, and picks the newest major the range allows. Raise the cap only together with a tested move of production to that major.

This page is for Silmaril operators who deploy or run the MCP server. Customer setup is hosted and URL-only; start with the [README](../README.md) and [customer guide](customer-guide.md) instead.

1. Configure the Firewall MCP audience and public OAuth client in `firewall-ui`.
2. Deploy or run `firewall-ui` with `SILMARIL_MCP_API_ENABLED=true`.
3. Configure this repo with `FIREWALL_UI_BASE_URL`, `MCP_PUBLIC_BASE_URL`, and `MCP_OAUTH_STATE_SECRET`. The secret must contain at least 32 high-entropy bytes; it signs OAuth client/state artifacts and encrypts the resource-bound MCP access and refresh credentials. Set `MCP_AUTH0_ORGANIZATION` only for an explicit single-org deployment; shared hosted deployments should leave it unset so Auth0 Universal Login can prompt for or discover the user's organization. `MCP_PUBLIC_BASE_URL` is the trusted public origin advertised through OAuth discovery.

For Vercel, configure Preview and Production independently. Each environment must point `FIREWALL_UI_BASE_URL` at the matching firewall-ui environment and `MCP_PUBLIC_BASE_URL` at its own stable public alias. Use different `MCP_OAUTH_STATE_SECRET` values for Preview and Production. Register the stable aliases and `/oauth/callback` URLs in Auth0; do not register ephemeral deployment URLs. The MCP project needs Auth0 public-client settings only and receives no AWS role or AWS credentials.
   For localhost testing, the Auth0 public MCP client must allow `http://localhost:3002/oauth/callback`; otherwise Auth0 will reject the local bridge with a callback URL mismatch.
   Leave `MCP_OAUTH_ALLOWED_REDIRECT_URIS` empty unless a hosted client callback must be registered; see [Client Redirect Allowlist](#client-redirect-allowlist).
   Configure `MCP_AUDIT_URL` before enabling full finding or trace detail. Those
   tools fail closed when the audit sink is absent, times out, or rejects an
   event.
4. Run the MCP server locally on a different port from `firewall-ui`:

```sh
npm install
FIREWALL_UI_BASE_URL=http://localhost:3001 MCP_PUBLIC_BASE_URL=http://localhost:3002 MCP_OAUTH_STATE_SECRET=dev-only-change-me-with-32-bytes-minimum PORT=3002 npm run dev
```

5. Add the local server to an MCP client:

```sh
codex mcp add silmaril-firewall --url http://localhost:3002/mcp
```

6. Start with aggregate tools:

```txt
list_firewalls
get_firewall
get_schema
get_metrics
list_findings
list_suspicious_users
get_investigation_packet
```

Use `get_finding` or `get_finding_trace` only after a compact evidence path is insufficient.

## Vercel Environment Contract

Configure stable aliases before adding Auth0 callbacks. Do not substitute an
ephemeral Vercel deployment URL.

| Variable | Preview | Production |
|---|---|---|
| `FIREWALL_UI_BASE_URL` | Stable firewall-ui Preview alias | `https://app.silmaril.dev` |
| `MCP_PUBLIC_BASE_URL` | Stable MCP Preview alias | `https://firewall-mcp.silmaril.dev` |
| `MCP_OAUTH_STATE_SECRET` | Preview-only 32+ byte secret | Separate Production 32+ byte secret |
| `MCP_AUTH0_ORGANIZATION` | Unset for shared organization discovery | Unset for shared organization discovery |
| `MCP_OAUTH_ALLOWED_REDIRECT_URIS` | Empty for loopback-only, or the exact Preview client callbacks | Empty for loopback-only, or the exact Production client callbacks |

Register `${MCP_PUBLIC_BASE_URL}/oauth/callback` for each stable alias in the
matching Auth0 public application. The MCP Vercel project must not receive
`AWS_ROLE_ARN`, AWS access keys, or any other AWS permission; every evidence
request goes through the matching firewall-ui environment with Auth0 OAuth.

## Client Redirect Allowlist

`MCP_OAUTH_ALLOWED_REDIRECT_URIS` accepts hosted client callbacks during dynamic
client registration. It defaults to empty, which keeps registration
loopback-only. Existing `http://localhost`, `http://127.0.0.1`, and IPv6 loopback
callbacks keep working unchanged.

Until this allowlist is set for that environment and the MCP app is deployed,
hosted ClickUp and Cursor registration is rejected at the callback check.
Enable the hosted callbacks first, then ask customers to connect. This describes
implemented server behavior; it does not mean Preview or Production already has
the allowlist configured. Other registration failures can still come from
unsupported client metadata or an upstream outage.

The value is a comma-separated allowlist of exact redirect URIs. Matching is
exact string comparison with no prefix matching, no normalization, and no
wildcards, so a trailing slash or a changed case is a different URI.

Intended entries for Preview and Production:

```
MCP_OAUTH_ALLOWED_REDIRECT_URIS=https://search.clickup-prod.com/connect/mcp,https://www.cursor.com/agents/mcp/oauth/callback,cursor://anysphere.cursor-mcp/oauth/callback
```

HTTPS entries are accepted generally. The only accepted native-scheme value is
that exact Cursor URI; other custom schemes are rejected. Entries carrying a
fragment, embedded credentials, or a wildcard are rejected.

A client can register hosted, native, and loopback callbacks together in one registration request.
Registration validates the whole request, so every URI in it must pass;
allowlisting part of the set does not yield a partially working client.

Boundaries to keep in mind:

- This list decides which callbacks may be registered. It does not grant tenant
  membership or widen evidence scope; access still follows the authenticated
  Silmaril organization and tenant.
- Shared hosted deployments leave `MCP_AUTH0_ORGANIZATION` unset.
- Browser origins stay separate. A missing `Origin` is allowed. An `Origin` must match the built-in set `https://chatgpt.com`, `https://chat.openai.com`, and `https://codex.openai.com`, plus comma-separated entries in `MCP_ADDITIONAL_ALLOWED_ORIGINS` or `MCP_ALLOWED_ORIGINS`. Those variables add origins; they do not replace the built-in set. Do not put browser origins on this redirect list.
- Auth0 keeps only the stable MCP host `/oauth/callback` as an upstream redirect.
  Do not add ClickUp or Cursor callbacks to Auth0.
- Configure Preview and Production separately, each against its own stable alias.

Removing an entry invalidates every signed registration that stored that URI.
`decodeRegistration` rejects the entire client if any stored redirect is no longer
allowed, so authorization, callback, token, and refresh all fail for that client,
including requests that use another still-allowed callback. The client must
re-register with the currently allowed callback set. Previously issued access
tokens remain valid until ordinary expiry; removal is not immediate access-token
revocation.

Applying a change requires a Vercel deploy, which needs separate authority. No
Firewall data-plane deploy or ECS smoke task is involved.

## Operator Notes

`firewall-ui` exposes `GET /api/mcp/v1/config` for MCP-server diagnostics and OAuth discovery support. It returns non-secret issuer, resource, scope, enabled-state, and public-client metadata.

Configure the Auth0 application used by `firewall-ui` as organization-scoped for shared hosted deployments. Use `organization_usage=require` with an organization prompt or discovery flow such as `organization_require_behavior=pre_login_prompt`, so Auth0 selects the organization before minting a token with `org_id`.

Enable **Allow Offline Access** on the Auth0 API for the Firewall MCP audience.
On the public Auth0 MCP application, enable the Refresh Token grant and rotating,
expiring refresh tokens. For clients registered to use that grant, the OAuth
bridge adds `offline_access` only to its upstream Auth0 authorization request. It
does not advertise that authorization-server scope as a Firewall MCP resource
permission or return it in the MCP credential scope.

The MCP host advertises itself as the authorization server for MCP clients. The same metadata document is served at `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`. Its
registration endpoint returns a unique signed client handle bound to exact HTTP
loopback callbacks plus any callbacks allowlisted through
`MCP_OAUTH_ALLOWED_REDIRECT_URIS`; it never exposes the shared Auth0 client ID. Registrations expire after 30 days. Every
authorization rejects `prompt=none`, requires S256 PKCE, and redirects directly
to Auth0 for the only consent prompt through the fixed hosted callback. Authorization codes and bridge state expire after 10 minutes. The
bridge passes the validated dynamic client name and a display-safe callback as
`ext-mcp-client-name` and `ext-mcp-client-callback`; the Auth0 hosted consent
template must render both values so the user can identify the client receiving
access. Treat both display values as untrusted text and rely on Auth0 template
escaping. The token endpoint verifies the returned Auth0 JWT RS256 signature, issuer,
audience, and expiry before issuing an encrypted credential bound to either
`/mcp` or `/admin/mcp`. The
inbound MCP credential is never forwarded to `firewall-ui`. Redirects are
disabled on every credential-bearing server-to-server request.

When a client omits `scope` from its registration or CIMD document, an
authorization request without `scope` receives aggregate scopes only:
`firewalls:read`, `metrics:read`, and `findings:read`. That client may still
request any scope the resource advertises. The public `401` challenge names
every supported scope, which is how Claude Code requests detail access at first
login, and step-up adds detail access to narrower credentials. A declared `scope` is the
ceiling for that client. Step-up challenges list the credential's current scopes
plus the missing ones so clients that re-authorize with exactly the challenged
scopes keep their existing access. `get_finding` requires explicit `findings:detail` and `payload:read`. `get_finding_trace` and `get_conversation` require explicit `trace:read`. `search_conversations`, `list_conversation_topics`, and `get_conversation_topic` require explicit `conversations:read`. If registration omits `grant_types`, the server records both `authorization_code` and `refresh_token`. Refresh credentials are
bound to the dynamic client and original resource, refresh requests cannot
expand scopes, and the bridge requires Auth0 refresh-token rotation before
returning a replacement credential. The sealed MCP refresh credential expires 30 days after issue. Access-token expiry follows the upstream `expires_in`, capped by the verified JWT `exp`.

When `MCP_AUTH0_ORGANIZATION` is unset and the client does not send an Auth0 organization ID, the MCP OAuth bridge forwards no `organization` parameter so Auth0 can prompt for or discover the organization. If a client explicitly sends `organization=org_...`, the bridge passes it through. Non-ID organization values are rejected locally instead of being forwarded to Auth0.

## Activity Telemetry

Public `/mcp` tool handlers can emit a minimal adoption event after the response
using `MCP_ACTIVITY_ENABLED=true` and `MCP_ACTIVITY_INGEST_KEY`. The key must be
at least 32 characters and exactly match the server-only key configured in
`firewall-ui`. Enabled-but-incomplete configuration is rejected. Each logical
tool call sends only tool name and success/error outcome with a 1.5-second
timeout and no retry; initialization, tool discovery, argument validation
failures, and `/admin/mcp` are excluded. Telemetry failure never changes tool
results.

## Security Limits And Audit

Public MCP requests that pass origin, credential, body, rate-limit, and scope checks revalidate the downstream credential through
the scope-neutral `GET /api/mcp/v1/principal` endpoint before the tool server handles them. Missing tokens, invalid credentials, disallowed origins, quota rejections, and insufficient-scope rejections stop before that call. A successful response must carry a valid `principal` attestation with the verified
subject, organization, tenant, and global `is_admin` flag. The proxy binds that
identity to the MCP credential before using it for pilot-scope checks. Admin
authority is refreshed per request and cannot be supplied through tool arguments.
The OAuth bridge reads firewall-ui's namespaced tenant claim; existing MCP
credentials without a tenant recover it from the verified preflight.

Missing or malformed principal attestations fail closed with `502`
`upstream_scope_unverified`; subject, organization, or tenant mismatches fail
with `502` `upstream_scope_mismatch`. There is no fallback to the schema route.
The `get_schema` tool still calls `GET /api/mcp/v1/schema` and still requires
`firewalls:read`.

Release dependency: the scope-neutral principal endpoint from
[`firewall-ui` PR 295](https://github.com/Silmaril-Security/firewall-ui/pull/295)
must be released before this MCP consumer. This change does not include a
deployment.

The MCP route rejects invalid credentials before JSON-RPC handling, rejects
JSON-RPC batches and non-JSON or oversized requests, and applies an actor/client
token bucket before upstream work. Higher-amplification `tools/call` costs are
`list_suspicious_users` 5; `group_findings`, `search_conversations`, and `get_conversation` 3; `get_investigation_packet`, `get_finding`, `get_finding_trace`, `list_conversation_topics`, and `get_conversation_topic` 2. Every other call costs 1.
`MCP_RATE_LIMIT_REQUESTS_PER_SECOND` defaults to 5,
`MCP_RATE_LIMIT_BURST` defaults to 10, and `MCP_MAX_REQUEST_BYTES` defaults to
256,000. Positive values are floored and clamped to 20 requests per second, burst 100, and 1,000,000 request bytes. A tool cost is also capped by the configured burst. `MCP_MAX_RESPONSE_BYTES` defaults to 1,000,000 and clamps to 5,000,000. For these numeric limits, and for the timeout, cache, and audit settings below, non-positive or non-numeric values use the defaults. Platform-level Vercel rate controls should remain enabled because the
application bucket is per warm runtime instance.

`MCP_UPSTREAM_TIMEOUT_MS` defaults to 10 seconds and clamps to 30 seconds. `search_conversations` and `get_conversation` use at least 25 seconds (`max(MCP_UPSTREAM_TIMEOUT_MS, 25000)`). Other upstream calls use the configured timeout. An upstream deadline returns a structured tool error with status `504` and code `upstream_timeout`. Public OAuth configuration is
cached for `MCP_PUBLIC_CONFIG_CACHE_MS` (30 seconds by default, clamped to 300 seconds) to bound
discovery amplification.

`get_finding`, `get_finding_trace`, and `get_conversation` return evidence only after
`MCP_AUDIT_URL` accepts one metadata-only event. The event includes `event_id`, `occurred_at`, actor subject and email, tenant, organization, OAuth client, `token_id`, `tool_name`, `target_firewall_id`, reason, outcome, `correlation_id`, and `deployment_version`. Finding tools record `target_finding_id`. `get_conversation` records `target_type` `conversation` and `target_reference_sha256` of the handle, not the raw handle.
The event excludes access tokens, payloads, traces, and conversation text. `MCP_AUDIT_TIMEOUT_MS`
defaults to 3 seconds and clamps to 10 seconds.

The separate `/admin/mcp` resource exposes only
`get_mcp_adoption_summary` and `list_mcp_activity`. Both accept `range` of `1d`, `7d`, `30d`, or `90d` (default `30d`) and an optional `tenant`. `list_mcp_activity` also accepts `actor_email`, `tool_name`, `outcome` (`success` or `error`), and `limit` from 1 to 100 (default 50). Before constructing that
server, the host calls `firewall-ui` `GET /api/mcp/v1/admin/access`. The two tools also require `firewalls:read` on the MCP credential. Its protected-resource metadata is at
`/.well-known/oauth-protected-resource/admin-mcp`.

## Local Validation

```sh
npm run lint
npm run typecheck
npm test
npm run build
```

`npm test` runs an SDK client over Streamable HTTP with mocked `firewall-ui` and
Auth0 responses. It verifies credential/resource binding, callback and PKCE
binding, Auth0-hosted client identity, signed JWT validation, refresh isolation, HTTP
401/403/429 behavior, batch/request caps, downstream credential separation,
normalized errors, admin preflight isolation, durable attributed sensitive
audit, and non-logging of payload canaries.
