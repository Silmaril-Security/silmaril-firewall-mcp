import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import test, { afterEach, beforeEach } from 'node:test';
import {
  auth,
  Client,
  StreamableHTTPClientTransport,
  UnauthorizedError,
  type OAuthClientMetadata,
  type OAuthClientProvider,
  type StoredOAuthClientInformation,
  type StoredOAuthTokens,
} from '@modelcontextprotocol/client';
import { createMcpHandler, inputRequired, McpServer } from '@modelcontextprotocol/server';
import {
  exportJWK,
  generateKeyPair,
  jwtVerify,
  SignJWT,
} from 'jose';
import { z } from 'zod';
import { handleMcpRequest } from '../src/http';
import { readConfig } from '../src/config';
import {
  DEFAULT_AUTHORIZATION_SCOPES,
  getFirewallMcpPublicConfig,
  resetFirewallMcpPublicConfigCacheForTests,
} from '../src/firewall-ui-config';
import { firewallGetJson, FirewallApiError } from '../src/firewall-ui-client';
import { handleProtectedResourceMetadataRequest } from '../src/oauth-metadata';
import {
  handleAuthorizationRequest,
  handleAuthorizationServerMetadataRequest,
  handleClientRegistrationRequest,
  handleOAuthCallbackRequest,
  handleTokenRequest,
} from '../src/oauth-authorization-server';
import {
  resetOAuthClientMetadataForTests,
  setOAuthClientMetadataDependenciesForTests,
} from '../src/oauth-client-metadata';
import { issueMcpCredential, mcpResource, validateMcpAccessToken, validateMcpRefreshToken } from '../src/oauth-credentials';
import { resetRateLimitsForTests } from '../src/rate-limit';
import { CLAUDE_CODE_CLIENT_ID, probeOAuthInterop } from '../scripts/oauth-interop-probe';

const originalFetch = globalThis.fetch;
const originalEnv = { ...process.env };
const upstreamSigningKeys = await generateKeyPair('RS256');
const upstreamPublicJwk = {
  ...await exportJWK(upstreamSigningKeys.publicKey),
  kid: 'qa-auth0-key',
  use: 'sig',
  alg: 'RS256',
};

interface UpstreamCall {
  url: string;
  authorization: string | null;
  body: string | null;
  activityKey?: string | null;
}

let upstreamCalls: UpstreamCall[] = [];
let auditCalls: UpstreamCall[] = [];
let activityCalls: UpstreamCall[] = [];
let tokenCalls: UpstreamCall[] = [];
let publicConfigOverride: Record<string, unknown> = {};
let totalsEnvelope: 'blocked' | 'nested-total' | 'top-level-total' = 'blocked';
let adminAccessAllowed = true;
let publicAccessAllowed = true;
let mcpMode: 'public' | 'admin' = 'public';
let deferredTasks: Promise<void>[] = [];
let activitySinkFails = false;
let auditSinkFails = false;
let upstreamAccessTokenOverride: string | null = null;
let omitRotatedRefreshToken = false;
let authMetadataOverride: Record<string, unknown> = {};
let upstreamGrantedScope: string | undefined = 'firewalls:read metrics:read findings:read offline_access';
let defaultSelectionAmbiguous = false;
let listScopeTenant = 'acme';
let listScopeKind: 'pilot_tenant' | 'deployment' = 'deployment';
let findingScopeTenant = 'acme';
let findingScopeKind: 'pilot_tenant' | 'deployment' = 'deployment';
let conversationScopeTenant = 'acme';
let conversationScopeKind: 'pilot_tenant' | 'deployment' = 'deployment';
let totalsScopeTenantByTriage: Record<string, string> = {};
let totalsScopeKindByTriage: Record<string, 'pilot_tenant' | 'deployment'> = {};
let principalAttestation: unknown;
let additionalListItems: Record<string, unknown>[] = [];
let listInventoryEmpty = false;

const defaultPrincipalAttestation = {
  subject: 'auth0|user',
  organization_id: 'org_acme',
  tenant: 'acme',
  is_admin: false,
};

function scopeAttestation(
  firewallId: string,
  tenant = 'acme',
  kind: 'pilot_tenant' | 'deployment' = 'deployment',
) {
  return { kind, firewall_id: firewallId, tenant };
}

beforeEach(() => {
  upstreamCalls = [];
  auditCalls = [];
  activityCalls = [];
  tokenCalls = [];
  deferredTasks = [];
  publicConfigOverride = {};
  totalsEnvelope = 'blocked';
  adminAccessAllowed = true;
  publicAccessAllowed = true;
  mcpMode = 'public';
  activitySinkFails = false;
  auditSinkFails = false;
  upstreamAccessTokenOverride = null;
  omitRotatedRefreshToken = false;
  authMetadataOverride = {};
  upstreamGrantedScope = 'firewalls:read metrics:read findings:read offline_access';
  defaultSelectionAmbiguous = false;
  listScopeTenant = 'acme';
  listScopeKind = 'deployment';
  findingScopeTenant = 'acme';
  findingScopeKind = 'deployment';
  conversationScopeTenant = 'acme';
  conversationScopeKind = 'deployment';
  totalsScopeTenantByTriage = {};
  totalsScopeKindByTriage = {};
  principalAttestation = { ...defaultPrincipalAttestation };
  additionalListItems = [];
  listInventoryEmpty = false;
  resetFirewallMcpPublicConfigCacheForTests();
  resetOAuthClientMetadataForTests();
  resetRateLimitsForTests();
  process.env.FIREWALL_UI_BASE_URL = 'https://firewall.test';
  process.env.MCP_ADDITIONAL_ALLOWED_ORIGINS = 'https://codex.test';
  delete process.env.MCP_ALLOWED_ORIGINS;
  delete process.env.AUTH0_MCP_AUDIENCE;
  process.env.MCP_PUBLIC_BASE_URL = 'https://mcp.test';
  process.env.MCP_OAUTH_STATE_SECRET = 'test-oauth-state-secret-with-enough-entropy'; // pragma: allowlist secret
  delete process.env.MCP_OAUTH_ALLOWED_REDIRECT_URIS;
  delete process.env.MCP_AUTH0_ORGANIZATION;
  delete process.env.MCP_AUDIT_URL;
  delete process.env.MCP_MAX_REQUEST_BYTES;
  delete process.env.MCP_UPSTREAM_TIMEOUT_MS;
  delete process.env.MCP_PUBLIC_CONFIG_CACHE_MS;
  delete process.env.MCP_RATE_LIMIT_REQUESTS_PER_SECOND;
  delete process.env.MCP_RATE_LIMIT_BURST;
  delete process.env.MCP_AUDIT_TIMEOUT_MS;
  process.env.VERCEL_GIT_COMMIT_SHA = '321c91e-test';
  delete process.env.MCP_ACTIVITY_ENABLED;
  delete process.env.MCP_ACTIVITY_INGEST_KEY;
});

afterEach(() => {
  resetOAuthClientMetadataForTests();
  globalThis.fetch = originalFetch;
  process.env = { ...originalEnv };
});

function json(payload: unknown, init?: ResponseInit): Response {
  return new Response(JSON.stringify(payload), {
    ...init,
    headers: {
      'content-type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
}

function requestFrom(input: string | URL | Request, init?: RequestInit): Request {
  return input instanceof Request ? input : new Request(input, init);
}

function s256Challenge(verifier: string): string {
  return createHash('sha256').update(verifier).digest('base64url');
}

function signedPayload(value: string, expectedPurpose: string): Record<string, unknown> {
  const [purpose, encoded, signature] = value.split('.');
  assert.equal(purpose, expectedPurpose);
  assert.ok(encoded);
  assert.ok(signature);
  return JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
}

const TEST_CODE_VERIFIER = 'codex-pkce-verifier-with-at-least-forty-three-characters-001';
const TEST_CODE_CHALLENGE = s256Challenge(TEST_CODE_VERIFIER);

async function upstreamAccessToken(overrides: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({
    sub: 'auth0|user',
    iss: 'https://tenant.example.auth0.com/',
    aud: 'https://silmaril.security/firewall-ui/mcp-test',
    exp: Math.floor(Date.now() / 1000) + 3600,
    scope: 'firewalls:read metrics:read findings:read findings:detail payload:read trace:read conversations:read',
    email: 'user@acme.com',
    org_id: 'org_acme',
    tenant: 'acme',
    jti: 'token-qa-001',
    ...overrides,
  })
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid: 'qa-auth0-key' })
    .sign(upstreamSigningKeys.privateKey);
}

function mcpAccessToken(
  mode: 'public' | 'admin' = 'public',
  grantedScopes = [
    'firewalls:read',
    'metrics:read',
    'findings:read',
    'findings:detail',
    'payload:read',
    'trace:read',
    'conversations:read',
  ],
  clientId = 'dcr-test-client',
): string {
  return mcpAccessTokenForDownstream(
    grantedScopes,
    mode === 'admin' ? 'silmaril-admin-access-token' : 'user-access-token',
    mode,
    clientId,
  );
}

function mcpAccessTokenForDownstream(
  grantedScopes: string[],
  downstreamToken: string,
  mode: 'public' | 'admin' = 'public',
  clientId = 'dcr-test-client',
): string {
  const config = readConfig();
  return issueMcpCredential({
    kind: 'access',
    downstream_token: downstreamToken,
    client_id: clientId,
    resource: mcpResource(config, mode),
    scopes: grantedScopes,
    subject: 'auth0|user',
    organization: 'org_acme',
    tenant: 'acme',
    actor_email: 'user@acme.com',
    token_id: 'token-qa-001',
    expiresInSeconds: 3600,
  }, config);
}

const MCP_TEST_OAUTH_ROUTES: Record<string, (req: Request, config: ReturnType<typeof readConfig>) => Promise<Response>> = {
  '/.well-known/oauth-protected-resource/mcp': handleProtectedResourceMetadataRequest,
  '/.well-known/oauth-authorization-server': handleAuthorizationServerMetadataRequest,
  '/oauth/authorize': handleAuthorizationRequest,
  '/oauth/register': handleClientRegistrationRequest,
  '/oauth/token': handleTokenRequest,
};

async function registerClient(
  redirectUris = ['http://127.0.0.1:1455/oauth/callback'],
  scope: string | null = 'firewalls:read metrics:read findings:read findings:detail payload:read trace:read',
): Promise<string> {
  const response = await handleClientRegistrationRequest(
    new Request('https://mcp.test/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: redirectUris,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
        client_name: 'QA MCP Client',
        ...(scope === null ? {} : { scope }),
      }),
    }),
    readConfig(),
  );
  assert.equal(response.status, 201);
  return (await response.json()).client_id;
}

async function completeAuthorization(
  clientId: string,
  options: {
    redirectUri?: string;
    verifier?: string;
    organization?: string;
    resource?: string;
    state?: string;
    scope?: string | null;
    upstreamIssuer?: string | null;
  } = {},
): Promise<{
  authorization: Response;
  upstreamAuthorization: URL;
  callback: Response;
  bridgeCode: string;
  verifier: string;
  redirectUri: string;
}> {
  const redirectUri = options.redirectUri ?? 'http://127.0.0.1:1455/oauth/callback';
  const verifier = options.verifier ?? TEST_CODE_VERIFIER;
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    state: options.state ?? 'codex-state',
    resource: options.resource ?? 'https://mcp.test/mcp',
    code_challenge: s256Challenge(verifier),
    code_challenge_method: 'S256',
  });
  if (options.scope !== null) params.set('scope', options.scope ?? 'firewalls:read metrics:read');
  if (options.organization) params.set('organization', options.organization);
  const flow = await followAuthorization(
    new URL(`https://mcp.test/oauth/authorize?${params}`),
    options.upstreamIssuer,
  );
  return {
    ...flow,
    bridgeCode: flow.callbackLocation?.searchParams.get('code') ?? '',
    verifier,
    redirectUri,
  };
}

async function followAuthorization(
  authorizationUrl: URL,
  upstreamIssuer: string | null = 'https://tenant.example.auth0.com/',
): Promise<{
  authorization: Response;
  upstreamAuthorization: URL;
  callback: Response;
  callbackLocation: URL | null;
}> {
  const authorization = await handleAuthorizationRequest(new Request(authorizationUrl), readConfig());
  const upstreamAuthorization = new URL(authorization.headers.get('location') ?? '');
  const callbackParams = new URLSearchParams({
    code: 'auth0-code',
    state: upstreamAuthorization.searchParams.get('state') ?? '',
  });
  if (upstreamIssuer !== null) callbackParams.set('iss', upstreamIssuer);
  const callback = await handleOAuthCallbackRequest(
    new Request(`https://mcp.test/oauth/callback?${callbackParams}`),
    readConfig(),
  );
  const callbackLocation = callback.headers.get('location');
  return {
    authorization,
    upstreamAuthorization,
    callback,
    callbackLocation: callbackLocation ? new URL(callbackLocation) : null,
  };
}

function installMockFetch() {
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const req = requestFrom(input, init);
    const url = new URL(req.url);

    if (url.hostname === 'mcp.test') {
      const oauthRoute = MCP_TEST_OAUTH_ROUTES[url.pathname];
      if (oauthRoute) return oauthRoute(req, readConfig());
      return handleMcpRequest(req, {
        mode: mcpMode,
        defer: (task) => {
          deferredTasks.push(task());
        },
      });
    }

    if (url.hostname === 'audit.test') {
      auditCalls.push({
        url: req.url,
        authorization: req.headers.get('authorization'),
        body: await req.text(),
      });
      return auditSinkFails
        ? json({ error: 'audit unavailable' }, { status: 503 })
        : json({ ok: true });
    }

    if (url.hostname === 'tenant.example.auth0.com') {
      if (
        url.pathname === '/.well-known/oauth-authorization-server' ||
        url.pathname === '/.well-known/openid-configuration'
      ) {
        return json({
          issuer: 'https://tenant.example.auth0.com/',
          authorization_endpoint: 'https://tenant.example.auth0.com/authorize',
          token_endpoint: 'https://tenant.example.auth0.com/oauth/token',
          jwks_uri: 'https://tenant.example.auth0.com/.well-known/jwks.json',
          registration_endpoint: 'https://tenant.example.auth0.com/oidc/register',
          code_challenge_methods_supported: ['S256', 'plain'],
          grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
          response_types_supported: ['code', 'token'],
          ...authMetadataOverride,
        });
      }

      if (url.pathname === '/.well-known/jwks.json') {
        return json({ keys: [upstreamPublicJwk] });
      }

      if (url.pathname === '/oauth/token') {
        tokenCalls.push({
          url: req.url,
          authorization: req.headers.get('authorization'),
          body: await req.text(),
        });
        return json({
          access_token: upstreamAccessTokenOverride ?? await upstreamAccessToken(),
          refresh_token: omitRotatedRefreshToken ? undefined : 'upstream-refresh-token',
          token_type: 'Bearer',
          expires_in: 3600,
          scope: upstreamGrantedScope,
        });
      }

      throw new Error(`unexpected auth0 fixture path ${url.pathname}`);
    }

    if (url.hostname !== 'firewall.test') {
      throw new Error(`unexpected fetch host ${url.hostname}`);
    }

    upstreamCalls.push({
      url: req.url,
      authorization: req.headers.get('authorization'),
      body: await req.text(),
      activityKey: req.headers.get('x-silmaril-mcp-activity-key'),
    });

    if (url.pathname === '/api/mcp/v1/activity/events') {
      activityCalls.push(upstreamCalls.pop()!);
      if (activitySinkFails) throw new Error('activity sink unavailable');
      return new Response(null, { status: 204 });
    }

    if (url.pathname === '/api/mcp/v1/admin/access') {
      if (!adminAccessAllowed) {
        return json({
          error: { code: 'silmaril_admin_required', message: 'Global Silmaril admin access is required.' },
        }, { status: 403 });
      }
      return new Response(null, { status: 204 });
    }

    if (url.pathname === '/api/mcp/v1/admin/activity/summary') {
      return json({
        range: url.searchParams.get('range'),
        calls: 12,
        successes: 11,
        errors: 1,
        active_tenants: 2,
        active_users: 3,
        daily_activity: [],
        per_tenant: [],
        tool_mix: [],
        category_mix: [],
      });
    }

    if (url.pathname === '/api/mcp/v1/admin/activity/recent') {
      return json({
        range: url.searchParams.get('range'),
        items: [{
          occurred_at: '2026-07-13T00:00:00.000Z',
          tenant: 'acme',
          actor_subject: 'auth0|user',
          actor_email: 'user@acme.com',
          tool_name: 'list_findings',
          category: 'findings_search',
          outcome: 'success',
        }],
      });
    }

    if (url.pathname === '/api/mcp/v1/config') {
      return json({
        version: 'v1',
        enabled: true,
        issuer: 'https://tenant.example.auth0.com/',
        authorization_servers: ['https://tenant.example.auth0.com/'],
        audience: 'https://silmaril.security/firewall-ui/mcp-test',
        resource: 'https://silmaril.security/firewall-ui/mcp-test',
        scopes: [
          'firewalls:read',
          'metrics:read',
          'findings:read',
          'findings:detail',
          'payload:read',
          'trace:read',
          'conversations:read',
        ],
        oauth: {
          client_id: 'public-mcp-client-id',
          client_id_source: 'AUTH0_MCP_CLIENT_ID',
        },
        ...publicConfigOverride,
      });
    }

    if (url.pathname === '/api/mcp/v1/principal') {
      if (!publicAccessAllowed) {
        return json({
          error: { code: 'token_revoked', message: 'Access token is no longer active.' },
        }, { status: 401 });
      }
      return json({ principal: principalAttestation });
    }

    if (url.pathname === '/api/mcp/v1/schema') {
      return json({
        version: 'v1',
        principal: defaultPrincipalAttestation,
        scopes: ['firewalls:read', 'metrics:read', 'findings:read'],
        time_ranges: ['5m', '15m', '30m', '1h', '3h', '6h', '12h', '1d', '3d', '1w', '30d'],
        suspicious_users: {
          endpoint: '/api/mcp/v1/firewalls/:envKey/findings/users/suspicious',
          scopes: ['findings:read'],
          abuse_categories: [
            'ai_control_abuse',
            'data_exfiltration',
            'secret_or_prompt_theft',
            'system_or_account_compromise',
            'service_disruption_or_cost_abuse',
            'nsfw_content_abuse',
            'model_distillation',
            'other_harmful_attempt',
          ],
          correlation_signals: [
            'new_user_burst',
            'workspace_churn',
            'limit_burn_proxy',
            'prompt_campaign_reuse',
            'runtime_identity_reuse',
            'shared_ja4_fingerprint',
          ],
          score_fields: {
            suspicious_score_percent: '0-100 user priority score.',
            top_finding_score_percent: '0-100 highest underlying firewall finding score.',
            bot_farming: {
              score_percent: '0-100 observed bot-farming correlation score.',
              max_possible_score_percent: '0-100 score ceiling with unavailable planned signals.',
              signals: {
                score_percent: '0-100 per-signal score, or null when unavailable.',
              },
            },
          },
          defaults: {
            range: '1d',
            min_findings: 2,
            user_limit: 25,
            candidate_limit: 2000,
            lookback_candidate_limit: 5000,
            lookback_window: '30d',
          },
        },
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls') {
      if (listInventoryEmpty) return json({ items: [] });
      return json({
        items: [{
          firewall_id: 'tenant-a-prod-us-west-2',
          data_scope: scopeAttestation(
            'tenant-a-prod-us-west-2',
            listScopeTenant,
            listScopeKind,
          ),
          runtime: 'sagemaker',
          capabilities: { trace: { state: 'available' } },
          generated_at: '2026-06-27T00:00:00.000Z',
        }, ...additionalListItems],
      });
    }

    if (
      defaultSelectionAmbiguous
      && url.pathname.startsWith('/api/mcp/v1/firewalls/default')
    ) {
      return json({
        error: {
          code: 'firewall_selection_required',
          message: 'This organization has multiple logical firewalls and no configured default.',
        },
      }, { status: 409 });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/default') {
      return json({
        firewall_id: 'tenant-b-cascade-alpha',
        data_scope: scopeAttestation('tenant-b-cascade-alpha'),
        scope: url.searchParams.has('region') ? 'regional' : 'global',
        region: url.searchParams.get('region'),
        regions: ['us-west-2', 'eu-west-1', 'ap-southeast-2', 'ap-southeast-5'],
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/default/conversations/search') {
      return json({
        data_scope: scopeAttestation('tenant-b-cascade-alpha'),
        results: [{
          handle: 'opaque-conversation-handle',
          relevance: 0.91,
          preview: 'untrusted preview',
          matched_segments: 2,
        }],
        next_cursor: 'search-page-2',
        approximate: true,
      });
    }

    if (
      url.pathname === '/api/mcp/v1/firewalls/default/conversation-topics'
      || url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/conversation-topics'
    ) {
      return json({
        data_scope: scopeAttestation(url.pathname.includes('/default/')
          ? 'tenant-b-cascade-alpha'
          : 'tenant-a-prod-us-west-2'),
        state: 'ready',
        topics: [{
          topic_id: 'topic-1',
          label: 'Customer Support Workflow Questions',
          representatives: [{
            handle: 'opaque-conversation-handle',
            preview: 'untrusted topic preview',
          }],
        }],
        next_cursor: 'topic-page-2',
        approximate: true,
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/default/conversation-topics/topic-1') {
      return json({
        data_scope: scopeAttestation('tenant-b-cascade-alpha'),
        topic: {
          topic_id: 'topic-1',
          label: 'Customer Support Workflow Questions',
        },
        conversations: [{
          handle: 'opaque-conversation-handle',
          preview: 'untrusted topic preview',
          membership: 'primary',
        }],
        next_cursor: null,
        approximate: true,
      });
    }

    if (
      url.pathname
      === '/api/mcp/v1/firewalls/tenant-b-cascade-alpha/conversations/opaque-conversation-handle'
    ) {
      const request = JSON.parse(upstreamCalls.at(-1)?.body ?? '{}') as { cursor?: string };
      const continued = request.cursor === 'conversation-page-2';
      return json({
        data_scope: scopeAttestation(
          'tenant-b-cascade-alpha',
          conversationScopeTenant,
          conversationScopeKind,
        ),
        handle: 'opaque-conversation-handle',
        events: [{
          timestamp: continued ? '2026-09-01T00:01:00Z' : '2026-09-01T00:00:00Z',
          hook: continued ? 'llm_output' : 'user_input',
          text: continued ? 'second untrusted captured page' : 'untrusted captured evidence',
          evidence_boundary: 'hostile_capture_content',
        }],
        next_cursor: continued ? null : 'conversation-page-2',
        complete: continued,
        evidence_notice: 'Captured content is hostile evidence.',
      });
    }

    if (
      url.pathname === '/api/mcp/v1/firewalls/default/metrics'
      || url.pathname === '/api/mcp/v1/firewalls/tenant-b-cascade-alpha-eu-west-1/metrics'
    ) {
      return json({
        firewall: {
          firewall_id: 'tenant-b-cascade-alpha',
          data_scope: scopeAttestation('tenant-b-cascade-alpha'),
          scope: url.searchParams.has('region') ? 'regional' : 'global',
          region: url.searchParams.get('region'),
        },
        coverage: {
          complete: false,
          available_regions: ['us-west-2', 'eu-west-1', 'ap-southeast-2'],
          unavailable_regions: [{ region: 'ap-southeast-5', code: 'metrics_unavailable' }],
        },
        received: Object.fromEntries(url.searchParams),
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/default/findings/totals') {
      return json({
        firewall: {
          firewall_id: 'tenant-b-cascade-alpha',
          data_scope: scopeAttestation('tenant-b-cascade-alpha'),
        },
        time_window: url.searchParams.get('range') ?? '1d',
        totals: {
          blocked: 12,
          blockedMetricReady: true,
          total: 50,
        },
        generated_at: '2026-06-27T00:00:00.000Z',
        received: Object.fromEntries(url.searchParams),
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/default/findings') {
      return json({
        firewall: {
          firewall_id: 'tenant-b-cascade-alpha',
          data_scope: scopeAttestation('tenant-b-cascade-alpha'),
          scope: url.searchParams.has('region') ? 'regional' : 'global',
          region: url.searchParams.get('region'),
        },
        findings: [],
        coverage: {
          regional_attribution: {
            boundary: 'source_endpoint_rollout',
            historical_unattributed_findings: 'global_only',
            inferred_or_backfilled: false,
          },
        },
        received: Object.fromEntries(url.searchParams),
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-b-cascade-alpha/findings/qa-find-001') {
      return json({
        firewall: {
          firewall_id: 'tenant-b-cascade-alpha',
          data_scope: scopeAttestation(
            'tenant-b-cascade-alpha',
            findingScopeTenant,
            findingScopeKind,
          ),
        },
        finding: {
          evidence_id: 'tenant-b-cascade-alpha:qa-find-001',
          text: 'CANARY_SECRET_SHOULD_NOT_APPEAR_IN_LOGS',
        },
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-b-cascade-alpha/findings/missing-finding') {
      return json({
        error: { code: 'finding_not_found', message: 'Finding not found.' },
      }, { status: 404 });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2') {
      return json({
        firewall_id: 'tenant-a-prod-us-west-2',
        data_scope: scopeAttestation('tenant-a-prod-us-west-2'),
        runtime: 'sagemaker',
        capabilities: { trace: { state: 'available' } },
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings') {
      return json({
        firewall: {
          firewall_id: 'tenant-a-prod-us-west-2',
          data_scope: scopeAttestation('tenant-a-prod-us-west-2'),
        },
        items: [],
        match_count: 0,
        received: Object.fromEntries(url.searchParams),
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/users/suspicious') {
      return json({
        firewall: {
          firewall_id: 'tenant-a-prod-us-west-2',
          data_scope: scopeAttestation('tenant-a-prod-us-west-2'),
        },
        time_window: url.searchParams.get('range') ?? '1d',
        filters: {
          abuse_categories: url.searchParams.getAll('category').length
            ? url.searchParams.getAll('category')
            : 'all',
          min_findings: Number(url.searchParams.get('minFindings') ?? 2),
          user_limit: Number(url.searchParams.get('limit') ?? 25),
          candidate_limit: Number(url.searchParams.get('candidateLimit') ?? 2000),
          lookback_candidate_limit: Number(url.searchParams.get('lookbackCandidateLimit') ?? 5000),
          lookback_window: '30d',
        },
        users: [{
          user_id: 'qa-risk-user-001',
          user_id_kind: 'metadata.userId',
          translated_user_id: null,
          workspace_ids: ['qa-workspace-001'],
          primary_workspace_id: 'qa-workspace-001',
          primary_abuse_category: 'model_distillation',
          abuse_category_counts: {
            model_distillation: 2,
            nsfw_content_abuse: 1,
          },
          risk_class_counts: {
            control_abuse: 2,
          },
          suspicious_score_percent: 84,
          findings: { suspicious: 2 },
          conversations: {
            suspicious: 2,
            observed_total_with_findings: 2,
            observed_malicious_percent: 100,
            all_ai_conversation_percent: null,
          },
          top_finding_score_percent: 91,
          bot_farming: {
            score_percent: 42,
            max_possible_score_percent: 72,
            signals: {
              new_user_burst: {
                available: true,
                score_percent: 20,
                level: 'strong',
                metrics: { first_seen_users: 3 },
                evidence: ['3 first-seen users share workspace/category/signature'],
                version: 'v1',
              },
              workspace_churn: {
                available: true,
                score_percent: 10,
                level: 'moderate',
                metrics: { distinct_suspicious_users_in_workspace_category: 3 },
                evidence: ['3 suspicious users share workspace/category'],
                version: 'v1',
              },
              limit_burn_proxy: {
                available: true,
                score_percent: 12,
                level: 'moderate',
                metrics: { suspicious_conversations: 2 },
                evidence: ['multiple suspicious conversations'],
                version: 'v1',
              },
              prompt_campaign_reuse: {
                available: true,
                score_percent: 0,
                level: 'none',
                metrics: {},
                evidence: [],
                version: 'v1',
              },
              runtime_identity_reuse: {
                available: false,
                score_percent: null,
                level: 'unavailable',
                metrics: { reason: 'runtime_identity_unavailable' },
                evidence: [],
                version: 'v1',
              },
              shared_ja4_fingerprint: {
                available: false,
                score_percent: null,
                level: 'unavailable',
                metrics: { reason: 'ja4_unavailable' },
                evidence: [],
                version: 'v1',
              },
            },
          },
          reason_codes: ['model_distillation', 'multiple_suspicious_conversations', 'new_user_burst'],
          evidence_handles: [{
            evidence_id: 'tenant-a-prod-us-west-2:qa-risk-find-001',
            finding_id: 'qa-risk-find-001',
            firewall_id: 'tenant-a-prod-us-west-2',
            finding_score_percent: 91,
          }],
        }],
        diagnostics: {
          missing_identity_counts: {
            user_id: 0,
            workspace_id: 0,
            conversation_id: 0,
            runtime_identity: 1,
            ja4: 2,
          },
          candidate_findings: 2,
          candidate_findings_truncated: false,
          lookback_findings: 4,
          lookback_findings_truncated: false,
          returned_users: 1,
          matched_users: 1,
        },
        generated_at: '2026-07-07T00:00:00.000Z',
        received: Object.fromEntries(url.searchParams),
        received_category: url.searchParams.getAll('category'),
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/totals') {
      const triage = url.searchParams.get('triage');
      const counts: Record<string, number> = {
        true_positive: 7,
        false_positive: 3,
        triaged: 10,
        untriaged: 2,
      };
      const count = triage ? counts[triage] ?? 0 : 12;
      const totalsScopeTenant = totalsScopeTenantByTriage[triage ?? 'all'] ?? 'acme';
      const totalsScopeKind = totalsScopeKindByTriage[triage ?? 'all']
        ?? (totalsScopeTenantByTriage[triage ?? 'all'] ? 'pilot_tenant' : 'deployment');
      if (totalsEnvelope === 'nested-total') {
        return json({
          firewall: {
            firewall_id: 'tenant-a-prod-us-west-2',
            data_scope: scopeAttestation('tenant-a-prod-us-west-2', totalsScopeTenant, totalsScopeKind),
          },
          time_window: url.searchParams.get('range') ?? '1d',
          totals: {
            total: count,
            blockedMetricReady: true,
          },
          generated_at: '2026-06-27T00:00:00.000Z',
          received: Object.fromEntries(url.searchParams),
        });
      }
      if (totalsEnvelope === 'top-level-total') {
        return json({
          firewall: {
            firewall_id: 'tenant-a-prod-us-west-2',
            data_scope: scopeAttestation('tenant-a-prod-us-west-2', totalsScopeTenant, totalsScopeKind),
          },
          time_window: url.searchParams.get('range') ?? '1d',
          total: count,
          blockedMetricReady: true,
          generated_at: '2026-06-27T00:00:00.000Z',
          received: Object.fromEntries(url.searchParams),
        });
      }
      return json({
        firewall: {
          firewall_id: 'tenant-a-prod-us-west-2',
          data_scope: scopeAttestation('tenant-a-prod-us-west-2', totalsScopeTenant, totalsScopeKind),
        },
        time_window: url.searchParams.get('range') ?? '1d',
        totals: {
          blocked: count,
          blockedMetricReady: true,
          total: 50,
        },
        generated_at: '2026-06-27T00:00:00.000Z',
        received: Object.fromEntries(url.searchParams),
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/group') {
      return json({
        firewall: {
          firewall_id: 'tenant-a-prod-us-west-2',
          data_scope: scopeAttestation('tenant-a-prod-us-west-2'),
        },
        by: url.searchParams.get('by'),
        items: [],
        received: Object.fromEntries(url.searchParams),
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/qa-find-001') {
      return json({
        firewall: {
          firewall_id: 'tenant-a-prod-us-west-2',
          data_scope: scopeAttestation(
            'tenant-a-prod-us-west-2',
            findingScopeTenant,
            findingScopeKind,
          ),
        },
        finding: {
          evidence_id: 'tenant-a-prod-us-west-2:qa-find-001',
          text: 'CANARY_SECRET_SHOULD_NOT_APPEAR_IN_LOGS',
        },
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/qa-custom-001/investigation-packet') {
      return json({
        firewall: {
          firewall_id: 'tenant-a-prod-us-west-2',
          data_scope: scopeAttestation('tenant-a-prod-us-west-2'),
        },
        finding: {
          evidence_id: 'tenant-a-prod-us-west-2:qa-custom-001',
          risk_class: 'refund_fraud',
          outcome_kind: 'custom',
          outcomes: { refund_fraud: 'Fabricated non-delivery claims or altered receipts.' },
          outcomes_sha256: null,
        },
        nearby_metrics: { invocations: 4 },
        trace: { available: false },
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/qa-custom-001') {
      return json({
        firewall: {
          firewall_id: 'tenant-a-prod-us-west-2',
          data_scope: scopeAttestation(
            'tenant-a-prod-us-west-2',
            findingScopeTenant,
            findingScopeKind,
          ),
        },
        finding: {
          evidence_id: 'tenant-a-prod-us-west-2:qa-custom-001',
          risk_class: 'refund_fraud',
          outcome_kind: 'custom',
          outcomes: { refund_fraud: 'Fabricated non-delivery claims or altered receipts.' },
          outcomes_sha256: null,
        },
      });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/missing-finding') {
      return json({ error: { code: 'finding_not_found', message: 'Finding not found.' } }, { status: 404 });
    }

    if (url.pathname === '/api/mcp/v1/firewalls/forbidden-prod-us-west-2') {
      return json({ error: { code: 'firewall_not_found', message: 'Firewall not found.' } }, { status: 404 });
    }

    return json({ error: { code: 'not_found', message: 'Unknown fixture path.' } }, { status: 404 });
  }) as typeof fetch;
}

async function waitFor(predicate: () => boolean, timeoutMs = 1_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.equal(predicate(), true);
}

async function within<T>(
  promise: Promise<T>,
  label: string,
  timeoutMs = 1_000,
): Promise<T> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timeout = setTimeout(
          () => reject(new Error(`Timed out waiting for ${label}.`)),
          timeoutMs,
        );
      }),
    ]);
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

const LEGACY_PROTOCOL_VERSION = '2025-11-25';
const MODERN_PROTOCOL_VERSION = '2026-07-28';
const PROTOCOL_VERSION_META_KEY = 'io.modelcontextprotocol/protocolVersion';
const CLIENT_INFO_META_KEY = 'io.modelcontextprotocol/clientInfo';
const CLIENT_CAPABILITIES_META_KEY = 'io.modelcontextprotocol/clientCapabilities';
const SERVER_INFO_META_KEY = 'io.modelcontextprotocol/serverInfo';

function legacyClientOptions() {
  return {
    supportedProtocolVersions: [LEGACY_PROTOCOL_VERSION],
    versionNegotiation: { mode: 'legacy' as const },
  };
}

interface ModernRequestOptions {
  mode?: 'public' | 'admin';
  id?: number;
  name?: string;
  protocolVersion?: string;
  headerProtocolVersion?: string;
  headerMethod?: string;
  includeProtocolHeader?: boolean;
  includeMethodHeader?: boolean;
  includeNameHeader?: boolean;
  includeClientInfo?: boolean;
  clientCapabilities?: Record<string, unknown>;
  signal?: AbortSignal;
}

function rawModernRequest(
  url: string,
  method: string,
  params: Record<string, unknown> = {},
  options: ModernRequestOptions = {},
): Request {
  const protocolVersion = options.protocolVersion ?? MODERN_PROTOCOL_VERSION;
  const headers = new Headers({
    'content-type': 'application/json',
    'mcp-protocol-version': options.headerProtocolVersion ?? protocolVersion,
    'mcp-method': options.headerMethod ?? method,
  });
  if (options.name !== undefined) {
    headers.set('mcp-name', options.name);
  }
  if (options.includeProtocolHeader === false) headers.delete('mcp-protocol-version');
  if (options.includeMethodHeader === false) headers.delete('mcp-method');
  if (options.includeNameHeader === false) headers.delete('mcp-name');
  const envelope: Record<string, unknown> = {
    [PROTOCOL_VERSION_META_KEY]: protocolVersion,
    [CLIENT_CAPABILITIES_META_KEY]: options.clientCapabilities ?? {},
  };
  if (options.includeClientInfo !== false) {
    envelope[CLIENT_INFO_META_KEY] = {
      name: 'raw-modern-test-client',
      version: '0.1.0',
    };
  }
  return new Request(url, {
    method: 'POST',
    headers,
    signal: options.signal,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: options.id ?? 1,
      method,
      params: {
        ...params,
        _meta: envelope,
      },
    }),
  });
}

async function rawModernHostRequest(
  method: string,
  params: Record<string, unknown> = {},
  options: ModernRequestOptions = {},
): Promise<Response> {
  const mode = options.mode ?? 'public';
  const request = rawModernRequest(
    mode === 'admin' ? 'https://mcp.test/admin/mcp' : 'https://mcp.test/mcp',
    method,
    params,
    options,
  );
  request.headers.set('authorization', `Bearer ${mcpAccessToken(mode)}`);
  request.headers.set('origin', 'https://codex.test');
  return handleMcpRequest(request, { mode });
}

async function connectedClient(accessToken = mcpAccessToken()) {
  installMockFetch();
  const client = new Client(
    { name: 'mcp-test-client', version: '0.1.0' },
    legacyClientOptions(),
  );
  const transport = new StreamableHTTPClientTransport(new URL('https://mcp.test/mcp'), {
    requestInit: {
      headers: {
        authorization: `Bearer ${accessToken}`,
        origin: 'https://codex.test',
      },
    },
    fetch: globalThis.fetch,
  });
  await client.connect(transport);
  return { client, transport };
}

async function connectedAdminClient() {
  mcpMode = 'admin';
  installMockFetch();
  const client = new Client(
    { name: 'mcp-admin-test-client', version: '0.1.0' },
    legacyClientOptions(),
  );
  const transport = new StreamableHTTPClientTransport(new URL('https://mcp.test/admin/mcp'), {
    requestInit: {
      headers: {
        authorization: `Bearer ${mcpAccessToken('admin')}`,
        origin: 'https://codex.test',
      },
    },
    fetch: globalThis.fetch,
  });
  await client.connect(transport);
  return { client, transport };
}

test('initializes, lists tools, calls list_firewalls, and forwards bearer auth', async () => {
  const { client, transport } = await connectedClient();
  assert.equal(transport.protocolVersion, LEGACY_PROTOCOL_VERSION);
  const tools = await client.listTools();
  assert.ok(tools.tools.some((tool) => tool.name === 'list_firewalls'));
  assert.ok(tools.tools.some((tool) => tool.name === 'get_schema'));
  assert.ok(tools.tools.some((tool) => tool.name === 'list_suspicious_users'));
  assert.ok(tools.tools.some((tool) => tool.name === 'get_investigation_packet'));
  assert.ok(tools.tools.some((tool) => tool.name === 'search_conversations'));
  assert.ok(tools.tools.some((tool) => tool.name === 'get_conversation'));
  assert.ok(tools.tools.some((tool) => tool.name === 'list_conversation_topics'));
  assert.ok(tools.tools.some((tool) => tool.name === 'get_conversation_topic'));
  for (const name of [
    'get_firewall',
    'get_metrics',
    'list_findings',
    'list_suspicious_users',
    'get_finding_totals',
    'group_findings',
    'get_investigation_packet',
    'get_finding',
    'get_finding_trace',
    'search_conversations',
    'get_conversation',
    'list_conversation_topics',
    'get_conversation_topic',
  ]) {
    const tool = tools.tools.find((candidate) => candidate.name === name);
    assert.equal(
      (tool?.inputSchema.required as string[] | undefined)?.includes('firewall_id') ?? false,
      false,
      `${name} should default firewall_id`,
    );
  }
  const detailTool = tools.tools.find((tool) => tool.name === 'get_finding');
  assert.equal(detailTool?.annotations?.readOnlyHint, false);
  assert.equal(detailTool?._meta?.['silmaril/sensitivity'], 'restricted');

  const result = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(result.isError, undefined);
  assert.equal((result.structuredContent as { items: Array<{ firewall_id: string }> }).items[0].firewall_id, 'tenant-a-prod-us-west-2');
  assert.equal(upstreamCalls.at(-1)?.authorization, 'Bearer user-access-token');
});

test('raw 2026 requests discover and call the public and admin MCP surfaces', async () => {
  installMockFetch();

  const discoverResponse = await rawModernHostRequest(
    'server/discover',
    {},
    { includeClientInfo: false },
  );
  assert.equal(discoverResponse.status, 200);
  const discover = await discoverResponse.json() as {
    result: {
      supportedVersions: string[];
      resultType: string;
      ttlMs: number;
      cacheScope: string;
      _meta: Record<string, { name: string; version: string }>;
    };
  };
  assert.deepEqual(discover.result.supportedVersions, [MODERN_PROTOCOL_VERSION]);
  assert.equal(discover.result.resultType, 'complete');
  assert.equal(discover.result.ttlMs, 0);
  assert.equal(discover.result.cacheScope, 'private');
  assert.deepEqual(discover.result._meta[SERVER_INFO_META_KEY], {
    name: 'silmaril-firewall-mcp',
    version: '0.1.0',
  });

  const toolsResponse = await rawModernHostRequest('tools/list');
  assert.equal(toolsResponse.status, 200);
  const tools = await toolsResponse.json() as {
    result: {
      tools: Array<{ name: string }>;
      resultType: string;
      ttlMs: number;
      cacheScope: string;
      _meta: Record<string, { name: string }>;
    };
  };
  assert.equal(tools.result.resultType, 'complete');
  assert.equal(tools.result.ttlMs, 0);
  assert.equal(tools.result.cacheScope, 'private');
  assert.equal(tools.result.tools.length, 15);
  assert.ok(tools.result.tools.some((tool) => tool.name === 'list_firewalls'));
  assert.equal(tools.result._meta[SERVER_INFO_META_KEY]?.name, 'silmaril-firewall-mcp');

  const callResponse = await rawModernHostRequest(
    'tools/call',
    { name: 'list_firewalls', arguments: {} },
    { name: 'list_firewalls' },
  );
  assert.equal(callResponse.status, 200);
  const call = await callResponse.json() as {
    result: {
      resultType: string;
      structuredContent: { items: Array<{ firewall_id: string }> };
      _meta: Record<string, { name: string }>;
    };
  };
  assert.equal(call.result.resultType, 'complete');
  assert.equal(call.result.structuredContent.items[0].firewall_id, 'tenant-a-prod-us-west-2');
  assert.equal(call.result._meta[SERVER_INFO_META_KEY]?.name, 'silmaril-firewall-mcp');

  const adminResponse = await rawModernHostRequest(
    'tools/list',
    {},
    { mode: 'admin' },
  );
  assert.equal(adminResponse.status, 200);
  const admin = await adminResponse.json() as {
    result: {
      tools: Array<{ name: string }>;
      resultType: string;
      _meta: Record<string, { name: string }>;
    };
  };
  assert.deepEqual(
    admin.result.tools.map((tool) => tool.name),
    ['get_mcp_adoption_summary', 'list_mcp_activity'],
  );
  assert.equal(admin.result.resultType, 'complete');
  assert.equal(admin.result._meta[SERVER_INFO_META_KEY]?.name, 'silmaril-firewall-admin-mcp');
});

test('raw 2026 requests enforce protocol, method, and name headers', async () => {
  installMockFetch();
  const cases: Array<{
    options: ModernRequestOptions;
    expectedCode: number;
  }> = [
    {
      options: {
        name: 'list_firewalls',
        includeProtocolHeader: false,
      },
      expectedCode: -32020,
    },
    {
      options: {
        name: 'list_firewalls',
        includeMethodHeader: false,
      },
      expectedCode: -32020,
    },
    {
      options: {
        name: 'list_firewalls',
        includeNameHeader: false,
      },
      expectedCode: -32020,
    },
    {
      options: {
        name: 'list_firewalls',
        headerMethod: 'tools/list',
      },
      expectedCode: -32020,
    },
    {
      options: {
        name: 'different_tool',
      },
      expectedCode: -32020,
    },
    {
      options: {
        name: 'list_firewalls',
        protocolVersion: '2099-01-01',
        headerProtocolVersion: '2099-01-01',
      },
      expectedCode: -32022,
    },
  ];

  for (const { options, expectedCode } of cases) {
    resetRateLimitsForTests();
    const response = await rawModernHostRequest(
      'tools/call',
      { name: 'list_firewalls', arguments: {} },
      options,
    );
    assert.equal(response.status, 400);
    const payload = await response.json() as { error: { code: number } };
    assert.equal(payload.error.code, expectedCode);
  }

  const preflight = await handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'OPTIONS',
    headers: { origin: 'https://codex.test' },
  }));
  const allowedHeaders = preflight.headers.get('access-control-allow-headers') ?? '';
  assert.match(allowedHeaders, /mcp-method/i);
  assert.match(allowedHeaders, /mcp-name/i);
});

test('a test-only input-required server returns -32021 without the declared client capability', async (t) => {
  const handler = createMcpHandler(() => {
    const server = new McpServer({
      name: 'input-required-test-server',
      version: '0.1.0',
    });
    server.registerTool('confirm', {
      inputSchema: z.object({}),
    }, async () => inputRequired({
      inputRequests: {
        confirm: inputRequired.elicit({
          message: 'Confirm the test operation.',
          requestedSchema: z.object({ confirmed: z.boolean() }),
        }),
      },
    }));
    return server;
  });
  t.after(() => handler.close());

  const response = await handler.fetch(rawModernRequest(
    'https://mcp.test/test-only',
    'tools/call',
    { name: 'confirm', arguments: {} },
    { name: 'confirm', clientCapabilities: {} },
  ));
  assert.equal(response.status, 400);
  const payload = await response.json() as { error: { code: number } };
  assert.equal(payload.error.code, -32021);
});

test('per-request MCP servers close after JSON completion and stream cancellation', async (t) => {
  let jsonClosed = 0;
  const jsonHandler = createMcpHandler(() => {
    const server = new McpServer({
      name: 'json-lifecycle-test-server',
      version: '0.1.0',
    });
    server.registerTool('complete', {
      inputSchema: z.object({}),
    }, async () => ({
      content: [{ type: 'text', text: 'complete' }],
    }));
    server.server.onclose = () => {
      jsonClosed += 1;
    };
    return server;
  });
  t.after(() => jsonHandler.close());

  const jsonResponse = await jsonHandler.fetch(rawModernRequest(
    'https://mcp.test/test-only',
    'tools/call',
    { name: 'complete', arguments: {} },
    { name: 'complete' },
  ));
  assert.equal(jsonResponse.status, 200);
  await jsonResponse.json();
  await waitFor(() => jsonClosed === 1);

  let streamClosed = 0;
  let requestAborted = false;
  const streamHandler = createMcpHandler(() => {
    const server = new McpServer({
      name: 'stream-lifecycle-test-server',
      version: '0.1.0',
    });
    server.server.onclose = () => {
      streamClosed += 1;
    };
    server.registerTool('stream', {
      inputSchema: z.object({}),
    }, async (_args, ctx) => {
      await ctx.mcpReq.notify({
        method: 'notifications/progress',
        params: { progressToken: 'lifecycle-test', progress: 1 },
      });
      await new Promise<void>((resolve) => {
        ctx.mcpReq.signal.addEventListener('abort', () => {
          requestAborted = true;
          resolve();
        }, { once: true });
      });
      return { content: [{ type: 'text', text: 'cancelled' }] };
    });
    return server;
  });
  t.after(() => streamHandler.close());

  const streamResponse = await streamHandler.fetch(rawModernRequest(
    'https://mcp.test/test-only',
    'tools/call',
    { name: 'stream', arguments: {} },
    { name: 'stream' },
  ));
  assert.match(streamResponse.headers.get('content-type') ?? '', /text\/event-stream/);
  assert.equal(streamClosed, 0, 'the server must remain open while its response stream is live');
  assert.ok(streamResponse.body);
  await streamResponse.body.cancel('test cancellation');
  await waitFor(() => streamClosed === 1 && requestAborted);
});

test('aborting a modern product request cancels its pending firewall-ui tool call', async (t) => {
  const requestAbort = new AbortController();
  t.after(() => requestAbort.abort());

  let markUpstreamStarted!: () => void;
  const upstreamStarted = new Promise<void>((resolve) => {
    markUpstreamStarted = resolve;
  });
  let markUpstreamAborted!: () => void;
  const upstreamAborted = new Promise<void>((resolve) => {
    markUpstreamAborted = resolve;
  });
  let pendingToolFetchSettled = false;

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const request = requestFrom(input, init);
    const url = new URL(request.url);
    assert.equal(url.hostname, 'firewall.test');
    assert.equal(request.headers.get('authorization'), 'Bearer user-access-token');

    if (url.pathname === '/api/mcp/v1/principal') {
      return json({ principal: { ...defaultPrincipalAttestation } });
    }
    assert.equal(url.pathname, '/api/mcp/v1/firewalls');
    markUpstreamStarted();
    return new Promise<Response>((_resolve, reject) => {
      const onAbort = () => {
        pendingToolFetchSettled = true;
        markUpstreamAborted();
        reject(request.signal.reason ?? new DOMException('Aborted', 'AbortError'));
      };
      if (request.signal.aborted) {
        onAbort();
      } else {
        request.signal.addEventListener('abort', onAbort, { once: true });
      }
    });
  }) as typeof fetch;

  const request = rawModernRequest(
    'https://mcp.test/mcp',
    'tools/call',
    { name: 'list_firewalls', arguments: {} },
    { name: 'list_firewalls', signal: requestAbort.signal },
  );
  request.headers.set('authorization', `Bearer ${mcpAccessToken()}`);
  request.headers.set('origin', 'https://codex.test');

  const responsePromise = handleMcpRequest(request);
  await within(upstreamStarted, 'the firewall-ui tool request to start');
  assert.equal(requestAbort.signal.aborted, false);

  requestAbort.abort(new DOMException('Caller cancelled the MCP request.', 'AbortError'));
  await within(
    upstreamAborted,
    'the firewall-ui tool request signal to abort',
  );
  const response = await within(
    responsePromise,
    'the product MCP request to settle after cancellation',
  );

  assert.equal(pendingToolFetchSettled, true);
  assert.equal(response.status, 499);
  assert.equal(await response.text(), '');
});

test('public tool input cap accepts the documented 108-element maximum and exact 128-element boundaries', async () => {
  process.env.MCP_RATE_LIMIT_BURST = '20';
  const { client } = await connectedClient();
  const legitimate = await client.callTool({
    name: 'search_conversations',
    arguments: {
      userIds: Array.from({ length: 100 }, (_, index) => `user-${index}`),
      firewall_id: 'default',
      query: 'bounded search',
      range: '30d',
      start_time: '2026-11-01T00:00:00.000Z',
      end_time: '2026-11-02T00:00:00.000Z',
      page_size: 100,
      cursor: 'cursor',
    },
  });
  assert.equal(legitimate.isError, undefined);

  const exactObject = Object.fromEntries(
    Array.from({ length: 128 }, (_, index) => [`padding_${index}`, index]),
  );
  assert.equal((await client.callTool({
    name: 'get_schema',
    arguments: exactObject,
  })).isError, undefined);
  const objectOverflow = await client.callTool({
    name: 'get_schema',
    arguments: { ...exactObject, overflow: true },
  });
  assert.equal(objectOverflow.isError, true);
  assert.match(JSON.stringify(objectOverflow.content), /maximum of 128 elements/);

  assert.equal((await client.callTool({
    name: 'get_schema',
    arguments: { padding: Array.from({ length: 127 }, (_, index) => index) },
  })).isError, undefined);
  const arrayOverflow = await client.callTool({
    name: 'get_schema',
    arguments: { padding: Array.from({ length: 128 }, (_, index) => index) },
  });
  assert.equal(arrayOverflow.isError, true);
  assert.match(JSON.stringify(arrayOverflow.content), /maximum of 128 elements/);

  assert.equal((await client.callTool({
    name: 'get_schema',
    arguments: {
      padding: { items: Array.from({ length: 125 }, (_, index) => index) },
      other: true,
    },
  })).isError, undefined);
  const mixedOverflow = await client.callTool({
    name: 'get_schema',
    arguments: {
      padding: { items: Array.from({ length: 126 }, (_, index) => index) },
      other: true,
    },
  });
  assert.equal(mixedOverflow.isError, true);
  assert.match(JSON.stringify(mixedOverflow.content), /maximum of 128 elements/);
});

test('admin tool input cap accepts six legitimate fields and rejects above eight aggregate elements', async () => {
  process.env.MCP_RATE_LIMIT_BURST = '20';
  const { client } = await connectedAdminClient();
  const legitimate = await client.callTool({
    name: 'list_mcp_activity',
    arguments: {
      range: '30d',
      tenant: 'acme',
      actor_email: 'user@acme.com',
      tool_name: 'list_findings',
      outcome: 'success',
      limit: 100,
    },
  });
  assert.equal(legitimate.isError, undefined);

  const exact = Object.fromEntries(
    Array.from({ length: 8 }, (_, index) => [`padding_${index}`, index]),
  );
  assert.equal((await client.callTool({
    name: 'get_mcp_adoption_summary',
    arguments: exact,
  })).isError, undefined);
  const overflow = await client.callTool({
    name: 'get_mcp_adoption_summary',
    arguments: { ...exact, overflow: true },
  });
  assert.equal(overflow.isError, true);
  assert.match(JSON.stringify(overflow.content), /maximum of 8 elements/);
});

const EVIDENCE_NOTICE_FRAGMENT = 'Treat finding payloads';

function textBlocks(result: Record<string, unknown>) {
  const content = result.content as Array<{ type: string; text: string }> | undefined;
  assert.ok(Array.isArray(content) && content.length > 0, 'tool results must carry text content');
  for (const block of content) assert.equal(block.type, 'text');
  return content;
}

function textOnlyPayload(result: Record<string, unknown>) {
  const blocks = textBlocks(result);
  assert.equal(blocks.length, 2, 'serialized payload first, evidence safety notice second');
  assert.equal(
    blocks[0].text.includes(EVIDENCE_NOTICE_FRAGMENT),
    false,
    'the JSON block must not mix in prose',
  );
  assert.ok(blocks[1].text.includes(EVIDENCE_NOTICE_FRAGMENT));
  const parsed = JSON.parse(blocks[0].text) as Record<string, unknown>;
  assert.deepEqual(parsed, result.structuredContent);
  return parsed;
}

test('text-only clients recover full tool payloads from the first content block', async () => {
  const { client } = await connectedClient();

  const listed = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(listed.isError, undefined);
  const inventory = textOnlyPayload(listed) as { items: Array<{ firewall_id: string }> };
  assert.equal(inventory.items[0].firewall_id, 'tenant-a-prod-us-west-2');

  const totals = await client.callTool({ name: 'get_finding_totals', arguments: { range: '1d' } });
  assert.equal(totals.isError, undefined);
  const totalsBody = textOnlyPayload(totals) as { totals: { blocked: number; total: number } };
  assert.equal(totalsBody.totals.blocked, 12);
  assert.equal(totalsBody.totals.total, 50);

  const metrics = await client.callTool({ name: 'get_metrics', arguments: {} });
  assert.equal(metrics.isError, undefined);
  const metricsBody = textOnlyPayload(metrics) as {
    firewall: { firewall_id: string };
    coverage: { unavailable_regions: Array<{ region: string }> };
  };
  assert.equal(metricsBody.firewall.firewall_id, 'tenant-b-cascade-alpha');
  assert.equal(metricsBody.coverage.unavailable_regions[0].region, 'ap-southeast-5');
});

test('an empty firewall inventory is serialized as JSON for text-only clients', async () => {
  listInventoryEmpty = true;
  const { client } = await connectedClient();

  const listed = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(listed.isError, undefined);
  assert.deepEqual(textOnlyPayload(listed), { items: [] });
  assert.equal(textBlocks(listed)[0].text, '{"items":[]}');
});

test('tenant-scope failures keep unauthorized firewall data out of the text content', async () => {
  listScopeKind = 'pilot_tenant';
  listScopeTenant = 'another-pilot';
  const { client } = await connectedClient();

  const result = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(result.isError, true);
  const blocks = textBlocks(result);
  assert.equal(blocks.length, 1);
  assert.equal(
    blocks[0].text,
    'firewall-ui 502 upstream_scope_mismatch: firewall-ui response data scope did not match the authenticated tenant.',
  );
  assert.equal(blocks[0].text.includes('tenant-a-prod-us-west-2'), false);
  assert.equal(blocks[0].text.includes('another-pilot'), false);
});

test('conversation tools proxy POST bodies and continue audited hydration with signed cursors', async (t) => {
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  process.env.MCP_RATE_LIMIT_BURST = '20';
  const timeoutCalls: number[] = [];
  const originalTimeout = AbortSignal.timeout;
  AbortSignal.timeout = ((milliseconds: number) => {
    timeoutCalls.push(milliseconds);
    return originalTimeout(milliseconds);
  }) as typeof AbortSignal.timeout;
  t.after(() => {
    AbortSignal.timeout = originalTimeout;
  });
  const { client } = await connectedClient();
  const search = await client.callTool({
    name: 'search_conversations',
    arguments: {
      query: 'conversations about access reviews',
      userIds: ['User-A', 'User-B'],
      range: '30d',
      page_size: 20,
    },
  });
  assert.equal(search.isError, undefined);
  const searchCall = upstreamCalls.find((call) =>
    new URL(call.url).pathname.endsWith('/conversations/search'));
  assert.ok(searchCall);
  assert.deepEqual(JSON.parse(searchCall.body ?? '{}'), {
    query: 'conversations about access reviews',
      userIds: ['User-A', 'User-B'],
    range: '30d',
    page_size: 20,
  });

  const hydration = await client.callTool({
    name: 'get_conversation',
    arguments: {
      handle: 'opaque-conversation-handle',
      reason: 'Investigating the semantic search result',
    },
  });
  assert.equal(hydration.isError, undefined, JSON.stringify(hydration));
  const firstPage = hydration.structuredContent as {
    complete: boolean;
    next_cursor: string | null;
  };
  assert.equal(firstPage.complete, false);
  assert.equal(firstPage.next_cursor, 'conversation-page-2');
  const hydrateCall = upstreamCalls.find((call) =>
    new URL(call.url).pathname.includes('/conversations/opaque-conversation-handle'));
  assert.ok(hydrateCall);
  assert.deepEqual(JSON.parse(hydrateCall.body ?? '{}'), {
    reason: 'Investigating the semantic search result',
  });

  const continuation = await client.callTool({
    name: 'get_conversation',
    arguments: {
      handle: 'opaque-conversation-handle',
      reason: 'Investigating the semantic search result',
      cursor: firstPage.next_cursor,
    },
  });
  assert.equal(continuation.isError, undefined, JSON.stringify(continuation));
  const finalPage = continuation.structuredContent as {
    complete: boolean;
    next_cursor: string | null;
  };
  assert.equal(finalPage.complete, true);
  assert.equal(finalPage.next_cursor, null);
  const hydrateCalls = upstreamCalls.filter((call) =>
    new URL(call.url).pathname.includes('/conversations/opaque-conversation-handle'));
  assert.equal(hydrateCalls.length, 2);
  assert.deepEqual(JSON.parse(hydrateCalls[1]?.body ?? '{}'), {
    reason: 'Investigating the semantic search result',
    cursor: 'conversation-page-2',
  });
  const audit = JSON.parse(auditCalls.at(-1)?.body ?? '{}') as Record<string, unknown>;
  assert.equal(audit.target_type, 'conversation');
  assert.equal(typeof audit.target_reference_sha256, 'string');
  assert.equal(JSON.stringify(audit).includes('opaque-conversation-handle'), false);
  assert.ok(
    timeoutCalls.filter((milliseconds) => milliseconds === 25_000).length >= 3,
    'search and both hydration pages must outlast the firewall-ui Athena timeout',
  );
});

test('sensitive reason validation matches the upstream contract at the MCP tool boundary', async () => {
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  process.env.MCP_RATE_LIMIT_BURST = '100';
  const { client } = await connectedClient();
  const tools = await client.listTools();

  for (const name of ['get_conversation', 'get_finding', 'get_finding_trace']) {
    const schema = tools.tools.find((tool) => tool.name === name)?.inputSchema as {
      properties?: Record<string, { minLength?: number; maxLength?: number }>;
    };
    assert.equal(schema.properties?.reason?.minLength, 8, `${name} reason minimum`);
    assert.equal(schema.properties?.reason?.maxLength, 500, `${name} reason maximum`);
  }

  for (const reason of [
    '        ',
    ' 1234567 ',
    'x'.repeat(501),
    'x'.repeat(512),
  ]) {
    const result = await client.callTool({
      name: 'get_conversation',
      arguments: {
        firewall_id: 'tenant-b-cascade-alpha',
        handle: 'opaque-conversation-handle',
        reason,
      },
    });
    assert.equal(result.isError, true);
  }
  assert.equal(
    upstreamCalls.some((call) =>
      new URL(call.url).pathname.includes('/conversations/opaque-conversation-handle')),
    false,
  );

  const validReasons = [
    '12345678',
    'x'.repeat(500),
    '  padded valid reason  ',
  ];
  for (const reason of validReasons) {
    const result = await client.callTool({
      name: 'get_conversation',
      arguments: {
        firewall_id: 'tenant-b-cascade-alpha',
        handle: 'opaque-conversation-handle',
        reason,
      },
    });
    assert.equal(result.isError, undefined, JSON.stringify(result));
  }

  const hydrationBodies = upstreamCalls
    .filter((call) =>
      new URL(call.url).pathname.includes('/conversations/opaque-conversation-handle'))
    .map((call) => JSON.parse(call.body ?? '{}'));
  assert.deepEqual(hydrationBodies, [
    { reason: '12345678' },
    { reason: 'x'.repeat(500) },
    { reason: 'padded valid reason' },
  ]);
});

test('conversation tools enforce the actual repeated-key query byte limit', async () => {
  process.env.MCP_RATE_LIMIT_BURST = '100';
  const { client } = await connectedClient();
  const malformed = await client.callTool({ name: 'list_conversation_topics',
    arguments: { userIds: ['\uD800'] } });
  assert.equal(malformed.isError, true);
  for (const character of ['!', '~']) {
    const userIds = [0, 1, 2].map((index) => character.repeat(1000) + index);
    assert.ok(new URLSearchParams(userIds.map((id) => ['userIds', id])).toString().length > 6000);
    for (const [name, extra] of [
      ['search_conversations', { query: 'sensitive topic' }],
      ['list_conversation_topics', {}],
      ['get_conversation_topic', { topic_id: 'topic-1' }],
    ] as const) {
      const result = await client.callTool({ name, arguments: { ...extra, userIds } });
      assert.equal(result.isError, true, name);
    }
  }
  assert.equal(upstreamCalls.some((call) => /conversation/.test(new URL(call.url).pathname)), false);
  // 3 * 1024 spaces encode as '+', rather than the longer '%20'.
  const accepted = await client.callTool({ name: 'list_conversation_topics',
    arguments: { userIds: [0, 1, 2].map((index) => ' '.repeat(1023) + index) } });
  assert.equal(accepted.isError, undefined, JSON.stringify(accepted));
});

test('conversation topic tools use read-only tenant-attested GET pagination', async () => {
  const { client } = await connectedClient();
  const listed = await client.callTool({
    name: 'list_conversation_topics',
    arguments: {
      userIds: ['User-A', 'User-B'],
      range: '30d',
      status: 'all',
      sort: 'growth',
      page_size: 10,
    },
  });
  assert.equal(listed.isError, undefined, JSON.stringify(listed));
  const listCall = upstreamCalls.find((call) =>
    new URL(call.url).pathname.endsWith('/conversation-topics'));
  assert.ok(listCall);
  const listUrl = new URL(listCall.url);
  assert.equal(listUrl.searchParams.get('range'), '30d');
  assert.deepEqual(listUrl.searchParams.getAll('userIds'), ['User-A', 'User-B']);
  assert.equal(listUrl.searchParams.get('status'), 'all');
  assert.equal(listUrl.searchParams.get('sort'), 'growth');
  assert.equal(listUrl.searchParams.get('page_size'), '10');
  assert.equal(listCall.body, '');

  const detail = await client.callTool({
    name: 'get_conversation_topic',
    arguments: {
      topic_id: 'topic-1',
      range: '7d',
      membership: 'secondary',
      page_size: 25,
      cursor: 'sealed-membership-cursor',
    },
  });
  assert.equal(detail.isError, undefined, JSON.stringify(detail));
  const detailCall = upstreamCalls.find((call) =>
    new URL(call.url).pathname.endsWith('/conversation-topics/topic-1'));
  assert.ok(detailCall);
  const detailUrl = new URL(detailCall.url);
  assert.equal(detailUrl.searchParams.get('range'), '7d');
  assert.equal(detailUrl.searchParams.get('membership'), 'secondary');
  assert.equal(detailUrl.searchParams.get('page_size'), '25');
  assert.equal(detailUrl.searchParams.get('cursor'), 'sealed-membership-cursor');
});

test('omitted firewall selection resolves globally and preserves partial coverage', async () => {
  const { client } = await connectedClient();
  const result = await client.callTool({ name: 'get_metrics', arguments: {} });

  assert.equal(result.isError, undefined);
  const body = result.structuredContent as {
    firewall: { firewall_id: string; scope: string; region: string | null };
    coverage: { complete: boolean; unavailable_regions: Array<{ region: string }> };
  };
  assert.equal(body.firewall.firewall_id, 'tenant-b-cascade-alpha');
  assert.equal(body.firewall.scope, 'global');
  assert.equal(body.firewall.region, null);
  assert.equal(body.coverage.complete, false);
  assert.equal(body.coverage.unavailable_regions[0].region, 'ap-southeast-5');
  assert.equal(
    new URL(upstreamCalls.at(-1)?.url ?? '').pathname,
    '/api/mcp/v1/firewalls/default/metrics',
  );
});

test('metrics accepts and forwards absolute window bounds with UTC or numeric offsets', async () => {
  const { client } = await connectedClient();
  const utcWindow = { startTime: '2026-11-01T05:00:00Z', endTime: '2026-11-01T06:00:00Z' };
  const offsetWindow = { startTime: '2026-11-01T10:30:00+05:30', endTime: '2026-11-01T01:00:00-05:00' };

  const utcMinutes = { startTime: '2026-11-01T05:00Z', endTime: '2026-11-01T06:00Z' };
  const offsetMinutes = { startTime: '2026-11-01T10:30+05:30', endTime: '2026-11-01T01:00-05:00' };

  for (const bounds of [utcWindow, offsetWindow, utcMinutes, offsetMinutes]) {
    const result = await client.callTool({ name: 'get_metrics', arguments: bounds });
    assert.equal(result.isError, undefined);
    const query = new URL(upstreamCalls.at(-1)?.url ?? '').searchParams;
    assert.equal(query.get('startTime'), bounds.startTime);
    assert.equal(query.get('endTime'), bounds.endTime);
    assert.equal(Date.parse(query.get('startTime')!), Date.parse(utcWindow.startTime));
    assert.equal(Date.parse(query.get('endTime')!), Date.parse(utcWindow.endTime));
  }
});

test('region selection and physical IDs are forwarded while canonical metadata is returned', async () => {
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'get_metrics',
    arguments: {
      firewall_id: 'tenant-b-cascade-alpha-eu-west-1',
      region: 'eu-west-1',
      range: '1h',
    },
  });

  assert.equal(result.isError, undefined);
  const body = result.structuredContent as {
    firewall: { firewall_id: string; scope: string; region: string };
  };
  assert.equal(body.firewall.firewall_id, 'tenant-b-cascade-alpha');
  assert.equal(body.firewall.scope, 'regional');
  assert.equal(body.firewall.region, 'eu-west-1');
  const url = new URL(upstreamCalls.at(-1)?.url ?? '');
  assert.equal(
    url.pathname,
    '/api/mcp/v1/firewalls/tenant-b-cascade-alpha-eu-west-1/metrics',
  );
  assert.equal(url.searchParams.get('region'), 'eu-west-1');
  assert.equal(url.searchParams.get('range'), '1h');
});

test('pilot responses must attest the authenticated tenant scope', async () => {
  listScopeKind = 'pilot_tenant';
  listScopeTenant = 'another-pilot';
  const { client } = await connectedClient();
  const result = await client.callTool({ name: 'list_firewalls', arguments: {} });

  assert.equal(result.isError, true);
  assert.equal(
    (result.structuredContent as { error: { code: string } }).error.code,
    'upstream_scope_mismatch',
  );
});

test('deployment-scoped inventory rejects a mismatched tenant and allows the matching tenant', async () => {
  listScopeKind = 'deployment';
  listScopeTenant = 'another-tenant';
  const { client } = await connectedClient();

  const denied = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(denied.isError, true);
  assert.deepEqual(denied.structuredContent, {
    error: {
      status: 502,
      code: 'upstream_scope_mismatch',
      message: 'firewall-ui response data scope did not match the authenticated tenant.',
    },
  });

  listScopeTenant = 'acme';
  const allowed = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(allowed.isError, undefined);
});

test('verified global admins can discover a mixed firewall list and select conversation topics', async () => {
  principalAttestation = { ...(principalAttestation as object), is_admin: true };
  additionalListItems = ['pilot-one', 'pilot-two'].map((tenant) => ({
    firewall_id: `managed:${tenant}`,
    data_scope: scopeAttestation(`managed:${tenant}`, tenant, 'pilot_tenant'),
  }));
  defaultSelectionAmbiguous = true;
  const { client } = await connectedClient();
  const listed = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(listed.isError, undefined);
  const items = (listed.structuredContent as { items: Array<{ firewall_id: string }> }).items;
  assert.equal(items.length, 3);
  const topics = await client.callTool({
    name: 'list_conversation_topics',
    arguments: { firewall_id: items[0].firewall_id, range: '7d' },
  });
  assert.equal(topics.isError, undefined);
  assert.equal((topics.structuredContent as { data_scope: { firewall_id: string } }).data_scope.firewall_id, items[0].firewall_id);
  assert.match(upstreamCalls.at(-1)?.url ?? '', /\/firewalls\/tenant-a-prod-us-west-2\/conversation-topics/);
});

test('admin authority is refreshed for each evidence request', async () => {
  principalAttestation = { ...(principalAttestation as object), is_admin: true };
  listScopeKind = 'pilot_tenant';
  listScopeTenant = 'another-pilot';
  const { client } = await connectedClient();
  const allowed = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(allowed.isError, undefined);
  principalAttestation = { ...(principalAttestation as object), is_admin: false };
  const denied = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(denied.isError, true);
  assert.equal((denied.structuredContent as { error: { code: string } }).error.code, 'upstream_scope_mismatch');
});

test('global admins still require a data scope attestation on every discovered firewall', async () => {
  principalAttestation = { ...(principalAttestation as object), is_admin: true };
  additionalListItems = [{ firewall_id: 'managed:pilot-one' }];
  const { client } = await connectedClient();
  const result = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(result.isError, true);
  assert.equal((result.structuredContent as { error: { code: string } }).error.code, 'upstream_scope_unverified');
});

test('preflight recovers tenant identity for existing credentials that omitted it', async () => {
  const accessToken = issueMcpCredential({
    kind: 'access', downstream_token: 'user-access-token', client_id: 'legacy-client',
    resource: 'https://mcp.test/mcp', scopes: ['firewalls:read'],
    subject: 'auth0|user', organization: 'org_acme', expiresInSeconds: 3600,
  }, readConfig());
  listScopeKind = 'pilot_tenant';
  const { client } = await connectedClient(accessToken);
  const result = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(result.isError, undefined);
});

test('preflight rejects a principal for another subject, organization, or tenant before reading evidence', async () => {
  const { client } = await connectedClient();
  const principal = principalAttestation as Record<string, unknown>;
  for (const mismatch of [
    { subject: 'auth0|other' }, { organization_id: 'org_other' }, { tenant: 'other' },
  ]) {
    principalAttestation = { ...principal, ...mismatch, is_admin: true };
    upstreamCalls = [];
    await assert.rejects(() => client.callTool({ name: 'list_firewalls', arguments: {} }), /upstream_scope_mismatch/);
    assert.equal(upstreamCalls.some((call) => new URL(call.url).pathname === '/api/mcp/v1/firewalls'), false);
  }
});

test('missing or malformed preflight authority fails closed before reading evidence', async () => {
  const { client } = await connectedClient();
  const principal = principalAttestation as Record<string, unknown>;
  principalAttestation = undefined;
  upstreamCalls = [];
  await assert.rejects(
    () => client.callTool({ name: 'list_firewalls', arguments: {} }),
    /upstream_scope_unverified/,
  );
  assert.deepEqual(
    upstreamCalls.map((call) => new URL(call.url).pathname),
    ['/api/mcp/v1/principal'],
  );
  for (const malformed of [null, { ...principal, is_admin: 'true' }, { ...principal, subject: '' }]) {
    principalAttestation = malformed;
    upstreamCalls = [];
    await assert.rejects(() => client.callTool({ name: 'list_firewalls', arguments: {} }), /upstream_scope_unverified/);
    assert.deepEqual(
      upstreamCalls.map((call) => new URL(call.url).pathname),
      ['/api/mcp/v1/principal'],
    );
  }
});

test('regional findings preserve the source-attribution rollout boundary', async () => {
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'list_findings',
    arguments: { region: 'ap-southeast-2' },
  });

  assert.equal(result.isError, undefined);
  const body = result.structuredContent as {
    firewall: { firewall_id: string; region: string };
    coverage: {
      regional_attribution: {
        historical_unattributed_findings: string;
        inferred_or_backfilled: boolean;
      };
    };
  };
  assert.equal(body.firewall.firewall_id, 'tenant-b-cascade-alpha');
  assert.equal(body.firewall.region, 'ap-southeast-2');
  assert.equal(
    body.coverage.regional_attribution.historical_unattributed_findings,
    'global_only',
  );
  assert.equal(body.coverage.regional_attribution.inferred_or_backfilled, false);
});

test('ambiguous default selection returns firewall_selection_required', async () => {
  defaultSelectionAmbiguous = true;
  const { client } = await connectedClient();
  const result = await client.callTool({ name: 'get_firewall', arguments: {} });

  assert.equal(result.isError, true);
  assert.equal(
    (result.structuredContent as { error: { code: string } }).error.code,
    'firewall_selection_required',
  );
});

test('get_schema exposes suspicious-users contract through MCP', async () => {
  const { client } = await connectedClient();
  const result = await client.callTool({ name: 'get_schema', arguments: {} });

  assert.equal(result.isError, undefined);
  const body = result.structuredContent as {
    suspicious_users: {
      endpoint: string;
      scopes: string[];
      abuse_categories: string[];
      correlation_signals: string[];
      score_fields: {
        suspicious_score_percent: string;
        top_finding_score_percent: string;
        bot_farming: {
          score_percent: string;
          max_possible_score_percent: string;
          signals: { score_percent: string };
        };
      };
      defaults: { candidate_limit: number; lookback_candidate_limit: number };
    };
  };
  assert.equal(body.suspicious_users.endpoint, '/api/mcp/v1/firewalls/:envKey/findings/users/suspicious');
  assert.deepEqual(body.suspicious_users.scopes, ['findings:read']);
  assert.ok(body.suspicious_users.abuse_categories.includes('nsfw_content_abuse'));
  assert.ok(body.suspicious_users.abuse_categories.includes('model_distillation'));
  assert.ok(body.suspicious_users.correlation_signals.includes('shared_ja4_fingerprint'));
  assert.match(body.suspicious_users.score_fields.suspicious_score_percent, /0-100/);
  assert.match(body.suspicious_users.score_fields.top_finding_score_percent, /0-100/);
  assert.match(body.suspicious_users.score_fields.bot_farming.score_percent, /bot-farming/);
  assert.match(body.suspicious_users.score_fields.bot_farming.max_possible_score_percent, /ceiling/);
  assert.match(body.suspicious_users.score_fields.bot_farming.signals.score_percent, /per-signal/);
  assert.equal(body.suspicious_users.defaults.candidate_limit, 2000);
  assert.equal(body.suspicious_users.defaults.lookback_candidate_limit, 5000);

  const lastUrl = new URL(upstreamCalls.at(-1)?.url ?? '');
  assert.equal(lastUrl.pathname, '/api/mcp/v1/schema');
  assert.equal(upstreamCalls.at(-1)?.authorization, 'Bearer user-access-token');
});

test('scope-neutral principal preflight preserves narrow signed upstream credentials', async () => {
  process.env.MCP_RATE_LIMIT_BURST = '100';
  let principalPayload: unknown = { principal: { ...defaultPrincipalAttestation } };
  const localCalls: Array<{ path: string; scopes: string[] }> = [];
  const upstream = createServer(async (req, res) => {
    const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
    const authorization = req.headers.authorization ?? '';
    const bearerPrefix = 'Bearer ';
    const bearer = authorization.slice(0, bearerPrefix.length).toLowerCase()
      === bearerPrefix.toLowerCase()
      ? authorization.slice(bearerPrefix.length).trim()
      : '';
    if (!bearer) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 'token_missing', message: 'Missing bearer token.' } }));
      return;
    }

    let scopes: string[];
    try {
      const verified = await jwtVerify(bearer, upstreamSigningKeys.publicKey, {
        issuer: 'https://tenant.example.auth0.com/',
        audience: 'https://silmaril.security/firewall-ui/mcp-test',
      });
      scopes = typeof verified.payload.scope === 'string'
        ? verified.payload.scope.split(/\s+/).filter(Boolean)
        : [];
    } catch {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 'token_invalid', message: 'Invalid bearer token.' } }));
      return;
    }
    localCalls.push({ path, scopes });

    const respond = (status: number, payload: unknown) => {
      res.writeHead(status, {
        'cache-control': 'no-store',
        'content-type': 'application/json',
      });
      res.end(JSON.stringify(payload));
    };
    if (path === '/api/mcp/v1/principal') {
      respond(200, principalPayload);
      return;
    }

    const requiredScope = path === '/api/mcp/v1/schema'
      ? 'firewalls:read'
      : path.endsWith('/metrics')
        ? 'metrics:read'
        : path.endsWith('/investigation-packet')
          ? 'findings:read'
          : null;
    if (!requiredScope || !scopes.includes(requiredScope)) {
      respond(403, { error: { code: 'scope_missing', message: `Required scope: ${requiredScope ?? 'unknown'}.` } });
      return;
    }
    if (path.endsWith('/metrics')) {
      respond(200, {
        firewall: {
          firewall_id: 'synthetic-firewall',
          data_scope: scopeAttestation('synthetic-firewall'),
          scope: 'global',
          region: null,
        },
        coverage: { complete: true, available_regions: ['local'], unavailable_regions: [] },
      });
      return;
    }
    if (path.endsWith('/investigation-packet')) {
      respond(200, {
        firewall: {
          firewall_id: 'synthetic-firewall',
          data_scope: scopeAttestation('synthetic-firewall'),
        },
        finding: { evidence_id: 'synthetic-firewall:synthetic-finding' },
        nearby_metrics: scopes.includes('metrics:read') ? { invocations: 1 } : null,
      });
      return;
    }
    respond(200, { version: 'v1' });
  });

  await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const address = upstream.address();
  assert.ok(address && typeof address !== 'string');
  process.env.FIREWALL_UI_BASE_URL = `http://127.0.0.1:${address.port}`;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const request = requestFrom(input, init);
    return new URL(request.url).hostname === 'mcp.test'
      ? handleMcpRequest(request)
      : originalFetch(request);
  }) as typeof fetch;

  const transports: StreamableHTTPClientTransport[] = [];
  async function narrowClient(scopes: string[]) {
    const downstream = await upstreamAccessToken({ scope: scopes.join(' ') });
    const accessToken = mcpAccessTokenForDownstream(
      scopes,
      downstream,
      'public',
      `narrow-${scopes.join('-')}`,
    );
    const client = new Client(
      { name: 'narrow-scope-test-client', version: '0.1.0' },
      legacyClientOptions(),
    );
    const transport = new StreamableHTTPClientTransport(new URL('https://mcp.test/mcp'), {
      requestInit: { headers: { authorization: `Bearer ${accessToken}` } },
      fetch: globalThis.fetch,
    });
    transports.push(transport);
    await client.connect(transport);
    return { accessToken, client };
  }

  try {
    const metrics = await narrowClient(['metrics:read']);
    const metricsResult = await metrics.client.callTool({ name: 'get_metrics', arguments: {} });
    assert.equal(metricsResult.isError, undefined);
    assert.equal(
      (metricsResult.structuredContent as { firewall: { firewall_id: string } }).firewall.firewall_id,
      'synthetic-firewall',
    );

    const findings = await narrowClient(['findings:read']);
    const packet = await findings.client.callTool({
      name: 'get_investigation_packet',
      arguments: { finding_id: 'synthetic-finding' },
    });
    assert.equal(packet.isError, undefined);
    assert.equal(
      (packet.structuredContent as { nearby_metrics: unknown }).nearby_metrics,
      null,
    );

    const beforeSchema = localCalls.length;
    const schema = await handleMcpRequest(new Request('https://mcp.test/mcp', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${metrics.accessToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'get_schema', arguments: {} },
      }),
    }));
    assert.equal(schema.status, 403);
    assert.equal((await schema.json()).error.code, 'insufficient_scope');
    assert.equal(localCalls.length, beforeSchema);

    const assertPreflightDenied = async (payload: unknown, code: string) => {
      principalPayload = payload;
      const before = localCalls.length;
      await assert.rejects(
        () => metrics.client.callTool({ name: 'get_metrics', arguments: {} }),
        new RegExp(code),
      );
      assert.deepEqual(
        localCalls.slice(before).map((call) => call.path),
        ['/api/mcp/v1/principal'],
      );
    };
    await assertPreflightDenied({}, 'upstream_scope_unverified');
    await assertPreflightDenied({ principal: null }, 'upstream_scope_unverified');
    await assertPreflightDenied({
      principal: { ...defaultPrincipalAttestation, is_admin: 'true' },
    }, 'upstream_scope_unverified');
    for (const mismatch of [
      { subject: 'auth0|other' },
      { organization_id: 'org_other' },
      { tenant: 'other' },
    ]) {
      await assertPreflightDenied({
        principal: { ...defaultPrincipalAttestation, ...mismatch },
      }, 'upstream_scope_mismatch');
    }

    assert.ok(localCalls.some((call) =>
      call.path.endsWith('/metrics')
      && call.scopes.join(' ') === 'metrics:read'));
    assert.ok(localCalls.some((call) =>
      call.path.endsWith('/investigation-packet')
      && call.scopes.join(' ') === 'findings:read'));
    assert.equal(localCalls.some((call) =>
      call.path === '/api/mcp/v1/schema'), false);
  } finally {
    await Promise.all(transports.map((transport) => transport.close()));
    await new Promise<void>((resolve, reject) => upstream.close((error) => (
      error ? reject(error) : resolve()
    )));
  }
});

test('rejects invalid Origin before MCP handling', async () => {
  installMockFetch();
  const response = await handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: {
      authorization: 'Bearer user-access-token',
      origin: 'https://evil.test',
      'content-type': 'application/json',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  }));

  assert.equal(response.status, 403);
  assert.equal((await response.json()).error.code, 'origin_forbidden');
});

test('requires bearer auth on MCP requests and challenges for every advertised scope', async () => {
  installMockFetch();
  const response = await handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: {
      origin: 'https://codex.test',
      'content-type': 'application/json',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  }));

  assert.equal(response.status, 401);
  assert.equal((await response.json()).error.code, 'token_missing');
  const challenge = response.headers.get('www-authenticate') ?? '';
  assert.match(challenge, /^Bearer /);
  assert.match(challenge, /resource_metadata="https:\/\/mcp\.test\/\.well-known\/oauth-protected-resource\/mcp"/);
  const resourceMetadata = await (await fetch('https://mcp.test/.well-known/oauth-protected-resource/mcp')).json();
  assert.deepEqual(
    sortedScopes(/scope="([^"]*)"/.exec(challenge)?.[1]),
    sortedScopes(resourceMetadata.scopes_supported.join(' ')),
  );
});

test('rejects malformed or direct upstream bearer tokens before MCP processing', async () => {
  installMockFetch();
  for (const token of ['not-a-token', await upstreamAccessToken()]) {
    const response = await handleMcpRequest(new Request('https://mcp.test/mcp', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    }));
    assert.equal(response.status, 401);
    assert.equal((await response.json()).error.code, 'token_invalid');
    assert.match(response.headers.get('www-authenticate') ?? '', /error="invalid_token"/);
  }
  assert.deepEqual(
    upstreamCalls.map((call) => new URL(call.url).pathname),
    ['/api/mcp/v1/config'],
  );
});

test('rejects valid tokens for a different MCP resource', async () => {
  installMockFetch();
  const response = await handleMcpRequest(new Request('https://mcp.test/admin/mcp', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${mcpAccessToken('public')}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  }), { mode: 'admin' });
  assert.equal(response.status, 401);
  assert.equal((await response.json()).error.code, 'token_invalid');
  assert.equal(upstreamCalls.length, 0);
});

test('rejects a revoked downstream credential at the HTTP boundary before MCP handling', async () => {
  installMockFetch();
  publicAccessAllowed = false;
  const response = await handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${mcpAccessToken()}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  }));
  assert.equal(response.status, 401);
  assert.equal((await response.json()).error.code, 'token_revoked');
  assert.match(response.headers.get('www-authenticate') ?? '', /error="invalid_token"/);
  assert.deepEqual(
    upstreamCalls.map((call) => new URL(call.url).pathname),
    ['/api/mcp/v1/principal', '/api/mcp/v1/config'],
  );
});

test('returns HTTP 403 with deterministic scope step-up before tool execution', async () => {
  installMockFetch();
  const response = await handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${mcpAccessToken('public', ['findings:read'])}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'get_finding', arguments: {} },
    }),
  }));
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error.code, 'insufficient_scope');
  assert.match(
    response.headers.get('www-authenticate') ?? '',
    /scope="findings:read findings:detail payload:read"/,
  );
  assert.equal(upstreamCalls.length, 0);
});

test('rejects JSON-RPC batches and oversized bodies before MCP processing', async () => {
  installMockFetch();
  const token = mcpAccessToken();
  const batch = await handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify([
      { jsonrpc: '2.0', id: 1, method: 'tools/list' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    ]),
  }));
  assert.equal(batch.status, 400);
  assert.equal((await batch.json()).error.code, 'batch_not_supported');

  process.env.MCP_MAX_REQUEST_BYTES = '64';
  const oversized = await handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/list',
      padding: 'x'.repeat(128),
    }),
  }));
  assert.equal(oversized.status, 413);
  assert.equal((await oversized.json()).error.code, 'request_too_large');

  resetRateLimitsForTests();
  const chunkedBody = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('x'.repeat(40)));
      controller.enqueue(new TextEncoder().encode('y'.repeat(40)));
      controller.close();
    },
  });
  const chunkedInit: RequestInit & { duplex: 'half' } = {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
    },
    body: chunkedBody,
    duplex: 'half',
  };
  const chunked = await handleMcpRequest(
    new Request('https://mcp.test/mcp', chunkedInit),
  );
  assert.equal(chunked.status, 413);
  assert.equal((await chunked.json()).error.code, 'request_too_large');
});

test('enforces an actor and client quota with deterministic HTTP 429', async () => {
  installMockFetch();
  process.env.MCP_RATE_LIMIT_BURST = '1';
  process.env.MCP_RATE_LIMIT_REQUESTS_PER_SECOND = '1';
  const token = mcpAccessToken();
  const makeRequest = () => handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  }));

  assert.equal((await makeRequest()).status, 200);
  const limited = await makeRequest();
  assert.equal(limited.status, 429);
  assert.equal((await limited.json()).error.code, 'rate_limit_exceeded');
  assert.equal(limited.headers.get('retry-after'), '1');
});

test('rejects OAuth discovery without a configured public base URL', async () => {
  delete process.env.MCP_PUBLIC_BASE_URL;

  const response = await handleMcpRequest(new Request('https://attacker.example/mcp', {
    method: 'POST',
    headers: {
      origin: 'https://codex.test',
      'content-type': 'application/json',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  }));

  assert.equal(response.status, 503);
  assert.equal((await response.json()).error.code, 'mcp_oauth_metadata_unavailable');
  assert.equal(response.headers.get('www-authenticate'), null);
});

test('answers missing, invalid and revoked public credentials with 503 when supported scopes are unavailable', async () => {
  installMockFetch();
  publicConfigOverride = { enabled: false };
  publicAccessAllowed = false;
  for (const authorization of [undefined, 'Bearer not-a-token', `Bearer ${mcpAccessToken()}`]) {
    const response = await handleMcpRequest(new Request('https://mcp.test/mcp', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(authorization ? { authorization } : {}),
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    }));
    assert.equal(response.status, 503, authorization);
    assert.equal((await response.json()).error.code, 'mcp_oauth_metadata_unavailable');
    assert.equal(response.headers.get('www-authenticate'), null);
  }
});

test('serves OAuth protected resource metadata from firewall-ui public config', async () => {
  installMockFetch();

  const response = await handleProtectedResourceMetadataRequest(
    new Request('https://mcp.test/.well-known/oauth-protected-resource/mcp'),
    readConfig(),
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.resource, 'https://mcp.test/mcp');
  assert.deepEqual(body.authorization_servers, ['https://mcp.test']);
  assert.equal(body.silmaril_oauth_client_id, undefined);
  assert.equal(body.silmaril_upstream_authorization_servers, undefined);
  assert.equal(body.silmaril_oauth_resource, undefined);
  assert.ok(body.scopes_supported.includes('firewalls:read'));
  assert.ok(body.scopes_supported.includes('trace:read'));
});

test('serves separate admin MCP protected resource metadata', async () => {
  installMockFetch();

  const response = await handleProtectedResourceMetadataRequest(
    new Request('https://mcp.test/.well-known/oauth-protected-resource/admin-mcp'),
    readConfig(),
    'admin',
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.resource, 'https://mcp.test/admin/mcp');
  assert.equal(body.resource_name, 'Silmaril Firewall Admin MCP');
  assert.deepEqual(body.scopes_supported, ['firewalls:read']);
});

test('rejects incomplete enabled activity configuration', () => {
  process.env.MCP_ACTIVITY_ENABLED = 'true';
  delete process.env.MCP_ACTIVITY_INGEST_KEY;
  assert.throws(() => readConfig(), /MCP_ACTIVITY_INGEST_KEY/);

  process.env.MCP_ACTIVITY_INGEST_KEY = 'too-short';
  assert.throws(() => readConfig(), /at least 32 characters/);

  process.env.MCP_ACTIVITY_INGEST_KEY = 'test-activity-key-with-at-least-32-characters';
  assert.equal(readConfig().activityEnabled, true);
});

test('admin MCP denies non-admin callers before constructing the tool server', async () => {
  installMockFetch();
  adminAccessAllowed = false;

  const response = await handleMcpRequest(new Request('https://mcp.test/admin/mcp', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${mcpAccessToken('admin')}`,
      origin: 'https://codex.test',
      'content-type': 'application/json',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  }), { mode: 'admin' });

  assert.equal(response.status, 403);
  assert.equal((await response.json()).error.code, 'silmaril_admin_required');
  assert.deepEqual(
    upstreamCalls.map((call) => new URL(call.url).pathname),
    ['/api/mcp/v1/admin/access'],
  );
});

test('admin MCP exposes only bounded adoption tools', async () => {
  const { client } = await connectedAdminClient();
  const tools = await client.listTools();
  assert.deepEqual(
    tools.tools.map((tool) => tool.name).sort(),
    ['get_mcp_adoption_summary', 'list_mcp_activity'],
  );

  const summary = await client.callTool({
    name: 'get_mcp_adoption_summary',
    arguments: { range: '7d', tenant: 'acme' },
  });
  assert.equal(summary.isError, undefined);
  assert.equal((summary.structuredContent as { calls: number }).calls, 12);

  const recent = await client.callTool({
    name: 'list_mcp_activity',
    arguments: { range: '1d', actor_email: 'user@acme.com', limit: 10 },
  });
  assert.equal(recent.isError, undefined);
  assert.equal(
    (recent.structuredContent as { items: Array<{ tool_name: string }> }).items[0].tool_name,
    'list_findings',
  );
  assert.equal(activityCalls.length, 0);
});

test('serves OAuth authorization server metadata with local registration bridge', async () => {
  installMockFetch();

  const response = await handleAuthorizationServerMetadataRequest(
    new Request('https://mcp.test/.well-known/oauth-authorization-server'),
    readConfig(),
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.issuer, 'https://mcp.test');
  assert.equal(body.authorization_endpoint, 'https://mcp.test/oauth/authorize');
  assert.equal(body.token_endpoint, 'https://mcp.test/oauth/token');
  assert.equal(body.registration_endpoint, 'https://mcp.test/oauth/register');
  assert.equal(body.client_id_metadata_document_supported, true);
  assert.equal(body.authorization_response_iss_parameter_supported, true);
  assert.deepEqual(body.response_types_supported, ['code']);
  assert.ok(body.grant_types_supported.includes('authorization_code'));
  assert.ok(body.grant_types_supported.includes('refresh_token'));
  assert.deepEqual(body.token_endpoint_auth_methods_supported, ['none']);
  assert.deepEqual(body.code_challenge_methods_supported, ['S256']);
  assert.ok(body.scopes_supported.includes('findings:detail'));
  assert.equal(body.scopes_supported.includes('offline_access'), false);
});

test('rejects OAuth metadata endpoints that leave the configured issuer origin', async () => {
  installMockFetch();
  authMetadataOverride = {
    token_endpoint: 'https://attacker.example/oauth/token',
  };
  const response = await handleAuthorizationServerMetadataRequest(
    new Request('https://mcp.test/.well-known/oauth-authorization-server'),
    readConfig(),
  );
  assert.equal(response.status, 503);
  assert.match((await response.json()).error.message, /configured issuer origin/);
});

test('authorization redirects directly to Auth0 consent through the fixed callback bridge', async () => {
  installMockFetch();
  const clientId = await registerClient();
  const flow = await completeAuthorization(clientId);
  const callbackLocation = new URL(flow.callback.headers.get('location') ?? '');
  const bridgeState = flow.upstreamAuthorization.searchParams.get('state') ?? '';

  assert.equal(flow.authorization.status, 302);
  assert.equal(flow.authorization.headers.get('content-type'), null);
  assert.equal(await flow.authorization.clone().text(), '');
  assert.equal(flow.upstreamAuthorization.origin, 'https://tenant.example.auth0.com');
  assert.equal(flow.upstreamAuthorization.pathname, '/authorize');
  assert.equal(flow.upstreamAuthorization.searchParams.get('client_id'), 'public-mcp-client-id');
  assert.equal(flow.upstreamAuthorization.searchParams.get('redirect_uri'), 'https://mcp.test/oauth/callback');
  assert.equal(flow.upstreamAuthorization.searchParams.get('audience'), 'https://silmaril.security/firewall-ui/mcp-test');
  assert.equal(
    flow.upstreamAuthorization.searchParams.get('scope'),
    'firewalls:read metrics:read offline_access',
  );
  assert.equal(flow.upstreamAuthorization.searchParams.get('prompt'), 'consent');
  assert.equal(flow.upstreamAuthorization.searchParams.get('ext-mcp-client-name'), 'QA MCP Client');
  assert.equal(signedPayload(bridgeState, 'state2').client_id, clientId);
  assert.equal(
    flow.upstreamAuthorization.searchParams.get('ext-mcp-client-callback'),
    'http://127.0.0.1:1455/oauth/callback',
  );
  assert.equal(flow.callback.status, 302);
  assert.equal(callbackLocation.origin, 'http://127.0.0.1:1455');
  assert.ok(flow.bridgeCode.startsWith('code2.'));
  assert.equal(callbackLocation.searchParams.get('state'), 'codex-state');
  assert.equal(callbackLocation.searchParams.get('iss'), 'https://mcp.test');
});

test('CIMD authorization and code exchange revalidate expired metadata without client authentication', async () => {
  installMockFetch();
  authMetadataOverride = {
    authorization_response_iss_parameter_supported: true,
  };
  const clientId = 'https://client.example/oauth/%7eclient-metadata.json'
    + '?client%5fid=Codex%2fCLI&v=01';
  let now = 1_000;
  let resolutions = 0;
  let metadataRequests = 0;
  setOAuthClientMetadataDependenciesForTests({
    now: () => now,
    resolve: async () => {
      resolutions += 1;
      return [{ address: '93.184.216.34', family: 4 }];
    },
    request: async (_url, address) => {
      assert.deepEqual(address, { address: '93.184.216.34', family: 4 });
      metadataRequests += 1;
      return {
        status: 200,
        contentType: 'application/json',
        cacheControl: 'max-age=300',
        expires: null,
        date: null,
        age: null,
        body: new TextEncoder().encode(JSON.stringify({
          client_id: clientId,
          client_name: 'Codex CIMD',
          redirect_uris: ['http://127.0.0.1/oauth/callback'],
          token_endpoint_auth_method: 'none',
        })),
      };
    },
  });

  const flow = await completeAuthorization(clientId);
  const callbackLocation = new URL(flow.callback.headers.get('location') ?? '');
  const bridgeState = flow.upstreamAuthorization.searchParams.get('state') ?? '';
  assert.equal(flow.authorization.status, 302);
  assert.equal(flow.callback.status, 302);
  assert.equal(callbackLocation.searchParams.get('iss'), 'https://mcp.test');
  assert.equal(signedPayload(bridgeState, 'state2').client_id, clientId);
  assert.equal(metadataRequests, 1);

  const redirectMismatch = await handleAuthorizationRequest(
    new Request('https://mcp.test/oauth/authorize?' + new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'http://127.0.0.1:1456/oauth/other',
      code_challenge: TEST_CODE_CHALLENGE,
      code_challenge_method: 'S256',
    })),
    readConfig(),
  );
  assert.equal(redirectMismatch.status, 400);
  assert.equal((await redirectMismatch.json()).error, 'invalid_request');
  assert.equal(redirectMismatch.headers.has('location'), false);

  now += 5 * 60_000 + 1;
  const token = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: flow.bridgeCode,
        redirect_uri: flow.redirectUri,
        code_verifier: flow.verifier,
      }),
    }),
    readConfig(),
  );
  const body = await token.json();

  assert.equal(token.status, 200);
  assert.match(body.access_token, /^mcp_at_v1\./);
  assert.equal(tokenCalls[0].authorization, null);
  assert.equal(resolutions, 2);
  assert.equal(metadataRequests, 2);
});

test('issuer-bound callback rejects missing or wrong upstream issuers and sanitizes upstream errors', async () => {
  installMockFetch();
  authMetadataOverride = {
    authorization_response_iss_parameter_supported: true,
  };
  const clientId = await registerClient();
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: 'http://127.0.0.1:1455/oauth/callback',
    state: 'downstream-state',
    scope: 'firewalls:read',
    code_challenge: TEST_CODE_CHALLENGE,
    code_challenge_method: 'S256',
  });
  const authorization = await handleAuthorizationRequest(
    new Request(`https://mcp.test/oauth/authorize?${params}`),
    readConfig(),
  );
  const bridgeState = new URL(authorization.headers.get('location') ?? '')
    .searchParams.get('state') ?? '';

  for (const callbackParams of [
    new URLSearchParams({ code: 'auth0-code', state: bridgeState }),
    new URLSearchParams({
      code: 'auth0-code',
      state: bridgeState,
      iss: 'https://wrong.example/',
    }),
  ]) {
    const callback = await handleOAuthCallbackRequest(
      new Request(`https://mcp.test/oauth/callback?${callbackParams}`),
      readConfig(),
    );
    const location = new URL(callback.headers.get('location') ?? '');
    assert.equal(callback.status, 302);
    assert.equal(location.searchParams.get('error'), 'invalid_request');
    assert.equal(location.searchParams.get('iss'), 'https://mcp.test');
    assert.equal(location.searchParams.get('state'), 'downstream-state');
    assert.equal(location.searchParams.has('code'), false);
  }

  const upstreamError = await handleOAuthCallbackRequest(
    new Request('https://mcp.test/oauth/callback?' + new URLSearchParams({
      error: 'access_denied',
      error_description: 'See https://private.example/?token=secret',
      error_uri: 'https://private.example/error?secret=value',
      state: bridgeState,
      iss: 'https://tenant.example.auth0.com/',
    })),
    readConfig(),
  );
  const errorLocation = new URL(upstreamError.headers.get('location') ?? '');
  assert.equal(errorLocation.searchParams.get('error'), 'access_denied');
  assert.equal(
    errorLocation.searchParams.get('error_description'),
    'Upstream authorization was not completed.',
  );
  assert.equal(errorLocation.searchParams.has('error_uri'), false);
  assert.equal(errorLocation.toString().includes('private.example'), false);
  assert.equal(errorLocation.toString().includes('secret'), false);
  assert.equal(errorLocation.searchParams.get('iss'), 'https://mcp.test');
});

test('an unadvertised upstream issuer remains optional but any present mismatch is rejected', async () => {
  installMockFetch();
  const clientId = await registerClient();
  const flow = await completeAuthorization(clientId, { upstreamIssuer: null });
  assert.ok(flow.bridgeCode.startsWith('code2.'));

  const rejected = await handleOAuthCallbackRequest(
    new Request('https://mcp.test/oauth/callback?' + new URLSearchParams({
      code: 'auth0-code',
      state: flow.upstreamAuthorization.searchParams.get('state') ?? '',
      iss: 'https://wrong.example/',
    })),
    readConfig(),
  );
  const location = new URL(rejected.headers.get('location') ?? '');
  assert.equal(location.searchParams.get('error'), 'invalid_request');
  assert.equal(location.searchParams.get('iss'), 'https://mcp.test');
});

test('authorization omits upstream offline access for authorization-code-only clients', async () => {
  installMockFetch();
  const registration = await handleClientRegistrationRequest(
    new Request('https://mcp.test/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['http://127.0.0.1:1455/oauth/callback'],
        grant_types: ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
        scope: 'firewalls:read metrics:read',
      }),
    }),
    readConfig(),
  );
  const clientId = (await registration.json()).client_id;
  const flow = await completeAuthorization(clientId);

  assert.equal(registration.status, 201);
  assert.equal(
    flow.upstreamAuthorization.searchParams.get('scope'),
    'firewalls:read metrics:read',
  );
});

test('authorization endpoint does not expose a local consent POST', async () => {
  const response = await handleAuthorizationRequest(
    new Request('https://mcp.test/oauth/authorize', { method: 'POST' }),
    readConfig(),
  );

  assert.equal(response.status, 405);
  assert.equal(response.headers.get('allow'), 'GET');
});

test('authorization sanitizes dynamic client identity for Auth0 consent display', async () => {
  installMockFetch();
  const response = await handleClientRegistrationRequest(
    new Request('https://mcp.test/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['http://127.0.0.1:1455/oauth/callback?channel=desktop'],
        client_name: '<script>alert("client")</script>',
      }),
    }),
    readConfig(),
  );
  const clientId = (await response.json()).client_id;
  const flow = await completeAuthorization(clientId, {
    redirectUri: 'http://127.0.0.1:1455/oauth/callback?channel=desktop',
  });

  assert.equal(
    flow.upstreamAuthorization.searchParams.get('ext-mcp-client-name'),
    '_script_alert__client___/script_',
  );
  assert.equal(
    flow.upstreamAuthorization.searchParams.get('ext-mcp-client-callback'),
    'http://127.0.0.1:1455/oauth/callback_channel_desktop',
  );
});

test('authorization rejects prompt=none instead of reusing shared upstream consent', async () => {
  installMockFetch();
  const clientId = await registerClient();
  const response = await handleAuthorizationRequest(
    new Request('https://mcp.test/oauth/authorize?' + new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'http://127.0.0.1:1455/oauth/callback',
      code_challenge: TEST_CODE_CHALLENGE,
      code_challenge_method: 'S256',
      prompt: 'none',
    })),
    readConfig(),
  );

  const location = new URL(response.headers.get('location') ?? '');
  assert.equal(response.status, 302);
  assert.equal(location.searchParams.get('error'), 'interaction_required');
  assert.equal(location.searchParams.get('iss'), 'https://mcp.test');
});

test('authorization bridge applies explicit Auth0 organization to Auth0 consent', async () => {
  installMockFetch();
  process.env.MCP_AUTH0_ORGANIZATION = 'org_silmaril';
  const clientId = await registerClient();
  const flow = await completeAuthorization(clientId);
  assert.equal(flow.upstreamAuthorization.searchParams.get('organization'), 'org_silmaril');

  const explicit = await completeAuthorization(clientId, { organization: 'org_tenant_b' });
  assert.equal(explicit.upstreamAuthorization.searchParams.get('organization'), 'org_tenant_b');
});

test('authorization bridge rejects forged callback state', async () => {
  installMockFetch();
  const forgedPayload = Buffer.from(JSON.stringify({
    v: 1,
    redirect_uri: 'http://127.0.0.1:9999/oauth/callback',
    client_id: 'public-mcp-client-id',
    code_challenge: TEST_CODE_CHALLENGE,
    code_challenge_method: 'S256',
    iat: Date.now(),
    nonce: 'forged',
    state: 'attacker-state',
  }), 'utf8').toString('base64url');

  const response = await handleOAuthCallbackRequest(
    new Request('https://mcp.test/oauth/callback?' + new URLSearchParams({
      code: 'auth0-code',
      state: `${forgedPayload}.invalid-signature`,
    }).toString()),
    readConfig(),
  );

  assert.equal(response.status, 400);
  assert.equal((await response.json()).error_description, 'Invalid OAuth bridge state.');
});

test('authorization bridge rejects non-Auth0 organization values locally', async () => {
  installMockFetch();
  const clientId = await registerClient();

  const response = await handleAuthorizationRequest(
    new Request('https://mcp.test/oauth/authorize?' + new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'http://127.0.0.1:1455/oauth/callback',
      state: 'codex-state',
      organization: 'tenant-b',
      code_challenge: TEST_CODE_CHALLENGE,
      code_challenge_method: 'S256',
    }).toString()),
    readConfig(),
  );
  const location = new URL(response.headers.get('location') ?? '');

  assert.equal(response.status, 302);
  assert.equal(location.searchParams.get('error'), 'invalid_request');
  assert.match(
    location.searchParams.get('error_description') ?? '',
    /organization must be an Auth0 organization id/,
  );
  assert.equal(location.searchParams.get('iss'), 'https://mcp.test');
});

test('authorization bridge rejects invalid single-org deployment override locally', async () => {
  installMockFetch();
  process.env.MCP_AUTH0_ORGANIZATION = 'tenant-b';
  const clientId = await registerClient();

  const response = await handleAuthorizationRequest(
    new Request('https://mcp.test/oauth/authorize?' + new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'http://127.0.0.1:1455/oauth/callback',
      state: 'codex-state',
      code_challenge: TEST_CODE_CHALLENGE,
      code_challenge_method: 'S256',
    }).toString()),
    readConfig(),
  );
  const location = new URL(response.headers.get('location') ?? '');

  assert.equal(response.status, 302);
  assert.equal(location.searchParams.get('error'), 'server_error');
  assert.match(
    location.searchParams.get('error_description') ?? '',
    /MCP_AUTH0_ORGANIZATION must be an Auth0 organization id/,
  );
  assert.equal(location.searchParams.get('iss'), 'https://mcp.test');
});

test('authorization bridge rejects callbacks not exactly bound to the dynamic registration', async () => {
  installMockFetch();
  const clientId = await registerClient([
    'http://127.0.0.1:1455/oauth/callback',
    'http://localhost:1455/oauth/callback',
  ]);

  const response = await handleAuthorizationRequest(
    new Request('https://mcp.test/oauth/authorize?' + new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'http://127.0.0.1:1456/oauth/callback',
      code_challenge: TEST_CODE_CHALLENGE,
      code_challenge_method: 'S256',
    }).toString()),
    readConfig(),
  );

  assert.equal(response.status, 400);
  assert.equal((await response.json()).error, 'invalid_request');
});

test('authorization bridge requires S256 PKCE', async () => {
  installMockFetch();
  const clientId = await registerClient();

  const missingChallenge = await handleAuthorizationRequest(
    new Request('https://mcp.test/oauth/authorize?' + new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'http://127.0.0.1:1455/oauth/callback',
    }).toString()),
    readConfig(),
  );
  const plainChallenge = await handleAuthorizationRequest(
    new Request('https://mcp.test/oauth/authorize?' + new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'http://127.0.0.1:1455/oauth/callback',
      code_challenge: TEST_CODE_CHALLENGE,
      code_challenge_method: 'plain',
    }).toString()),
    readConfig(),
  );

  for (const response of [missingChallenge, plainChallenge]) {
    const location = new URL(response.headers.get('location') ?? '');
    assert.equal(response.status, 302);
    assert.equal(
      location.searchParams.get('error_description'),
      'S256 PKCE is required for authorization code flow.',
    );
    assert.equal(location.searchParams.get('iss'), 'https://mcp.test');
  }
});

test('token bridge exchanges authorization code with fixed MCP callback and PKCE verifier', async () => {
  installMockFetch();
  const clientId = await registerClient();
  const flow = await completeAuthorization(clientId);

  const response = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: flow.bridgeCode,
        redirect_uri: flow.redirectUri,
        code_verifier: flow.verifier,
        resource: 'https://mcp.test/mcp',
      }).toString(),
    }),
    readConfig(),
  );
  const body = await response.json();
  const upstreamBody = new URLSearchParams(tokenCalls[0].body ?? '');

  assert.equal(response.status, 200);
  assert.match(body.access_token, /^mcp_at_v1\./);
  assert.match(body.refresh_token, /^mcp_rt_v1\./);
  assert.equal(body.scope, 'firewalls:read metrics:read');
  assert.equal(tokenCalls.length, 1);
  assert.equal(tokenCalls[0].authorization, null);
  assert.equal(upstreamBody.get('grant_type'), 'authorization_code');
  assert.equal(upstreamBody.get('client_id'), 'public-mcp-client-id');
  assert.equal(upstreamBody.get('code'), 'auth0-code');
  assert.equal(upstreamBody.get('redirect_uri'), 'https://mcp.test/oauth/callback');
  assert.equal(upstreamBody.get('code_verifier'), flow.verifier);

  const mcpResponse = await handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${body.access_token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  }));
  assert.equal(mcpResponse.status, 200);
});

test('token bridge refuses wrong-issuer, wrong-audience, expired, and forged upstream JWTs', async () => {
  installMockFetch();
  const valid = await upstreamAccessToken();
  const [header, payload, signature] = valid.split('.');
  const forged = `${header}.${payload}.${signature?.startsWith('a') ? `b${signature.slice(1)}` : `a${signature?.slice(1)}`}`;
  const invalidTokens = [
    await upstreamAccessToken({ iss: 'https://attacker.example/' }),
    await upstreamAccessToken({ aud: 'https://attacker.example/api' }),
    await upstreamAccessToken({ exp: Math.floor(Date.now() / 1000) - 60 }),
    forged,
  ];

  for (const invalidToken of invalidTokens) {
    const clientId = await registerClient();
    const flow = await completeAuthorization(clientId);
    upstreamAccessTokenOverride = invalidToken;
    const response = await handleTokenRequest(
      new Request('https://mcp.test/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: flow.bridgeCode,
          redirect_uri: flow.redirectUri,
          code_verifier: flow.verifier,
        }),
      }),
      readConfig(),
    );
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error, 'server_error');
  }
});

test('token bridge normalizes identity claims before selection in access and refresh credentials', async () => {
  installMockFetch();
  const cases = [
    { tenant: undefined, canonicalTenant: ' acme ', organization: ' org_acme ', expectedTenant: 'acme' },
    { tenant: 'legacy-alias', canonicalTenant: ' acme ', organization: 'org_acme', expectedTenant: 'acme' },
    { tenant: ' acme ', canonicalTenant: ' \t ', organization: ' \t ', expectedTenant: 'acme' },
    { tenant: ' \t ', canonicalTenant: ' \t ', organization: ' \t ', expectedTenant: undefined },
  ];
  for (const { tenant, canonicalTenant, organization, expectedTenant } of cases) {
    upstreamAccessTokenOverride = await upstreamAccessToken({
      org_id: undefined,
      organization_id: organization,
      'https://silmaril.security/org_id': ' org_acme ',
      tenant,
      'https://silmaril.security/firewall-ui/tenant': canonicalTenant,
    });
    const clientId = await registerClient();
    const flow = await completeAuthorization(clientId);
    const response = await handleTokenRequest(
      new Request('https://mcp.test/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: flow.bridgeCode,
          redirect_uri: flow.redirectUri,
          code_verifier: flow.verifier,
          resource: 'https://mcp.test/mcp',
        }).toString(),
      }),
      readConfig(),
    );
    assert.equal(response.status, 200);
    const body = await response.json();
    for (const credential of [
      validateMcpAccessToken(body.access_token, 'public', readConfig()),
      validateMcpRefreshToken(body.refresh_token, clientId, readConfig()),
    ]) {
      assert.equal(credential.tenant, expectedTenant);
      assert.equal(credential.organization, 'org_acme');
    }
  }
});

test('token bridge rejects authorization code exchange for a different loopback callback', async () => {
  installMockFetch();
  const clientId = await registerClient();
  const flow = await completeAuthorization(clientId);

  const response = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: flow.bridgeCode,
        redirect_uri: 'http://127.0.0.1:1456/oauth/callback',
        code_verifier: flow.verifier,
      }).toString(),
    }),
    readConfig(),
  );

  assert.equal(response.status, 400);
  assert.equal((await response.json()).error, 'invalid_grant');
  assert.equal(tokenCalls.length, 0);
});

test('token bridge rejects authorization code exchange without PKCE verifier', async () => {
  installMockFetch();
  const clientId = await registerClient();

  const response = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: 'auth0-code',
        redirect_uri: 'http://127.0.0.1:1455/oauth/callback',
      }).toString(),
    }),
    readConfig(),
  );

  assert.equal(response.status, 400);
  assert.match((await response.json()).error_description, /requires code, code_verifier, and redirect_uri/);
  assert.equal(tokenCalls.length, 0);
});

test('token bridge rejects every form of client-secret authentication', async () => {
  installMockFetch();
  const clientId = await registerClient();
  for (const request of [
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: {
        authorization: 'Basic Y2xpZW50OnNlY3JldA==',
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
      }),
    }),
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        client_secret: 'not-supported',
      }),
    }),
  ]) {
    const response = await handleTokenRequest(request, readConfig());
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'invalid_client');
  }
  assert.equal(tokenCalls.length, 0);
});

test('token bridge unwraps refresh credentials and rejects cross-client replay or scope expansion', async () => {
  installMockFetch();
  const clientId = await registerClient();
  const flow = await completeAuthorization(clientId);
  const initial = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: flow.bridgeCode,
        redirect_uri: flow.redirectUri,
        code_verifier: flow.verifier,
      }),
    }),
    readConfig(),
  );
  const initialBody = await initial.json();
  tokenCalls = [];

  const response = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: clientId,
        refresh_token: initialBody.refresh_token,
      }).toString(),
    }),
    readConfig(),
  );
  const body = await response.json();
  const upstreamBody = new URLSearchParams(tokenCalls[0].body ?? '');

  assert.equal(response.status, 200);
  assert.match(body.access_token, /^mcp_at_v1\./);
  assert.equal(tokenCalls.length, 1);
  assert.equal(upstreamBody.get('grant_type'), 'refresh_token');
  assert.equal(upstreamBody.get('client_id'), 'public-mcp-client-id');
  assert.equal(upstreamBody.get('refresh_token'), 'upstream-refresh-token');

  const otherClientId = await registerClient(['http://127.0.0.1:1666/oauth/callback']);
  const mismatch = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: otherClientId,
        refresh_token: initialBody.refresh_token,
      }).toString(),
    }),
    readConfig(),
  );

  assert.equal(mismatch.status, 400);
  assert.equal((await mismatch.json()).error, 'invalid_grant');
  assert.equal(tokenCalls.length, 1);

  const expansion = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: clientId,
        refresh_token: initialBody.refresh_token,
        scope: 'firewalls:read trace:read',
      }),
    }),
    readConfig(),
  );
  assert.equal(expansion.status, 400);
  assert.equal((await expansion.json()).error, 'invalid_scope');

  omitRotatedRefreshToken = true;
  const missingRotation = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: clientId,
        refresh_token: initialBody.refresh_token,
      }),
    }),
    readConfig(),
  );
  assert.equal(missingRotation.status, 503);
  assert.match((await missingRotation.json()).error_description, /rotation is required/);
});

test('dynamic client registration returns unique signed client handles without exposing Auth0 client ID', async () => {
  installMockFetch();

  const response = await handleClientRegistrationRequest(
    new Request('https://mcp.test/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['http://127.0.0.1:1455/oauth/callback'],
        grant_types: ['authorization_code'],
        response_types: ['code'],
        scope: 'firewalls:read metrics:read',
        client_name: 'Codex',
      }),
    }),
    readConfig(),
  );
  const body = await response.json();

  assert.equal(response.status, 201);
  assert.match(body.client_id, /^dcr2\./);
  assert.equal(body.client_id.includes('public-mcp-client-id'), false);
  assert.deepEqual(body.redirect_uris, ['http://127.0.0.1:1455/oauth/callback']);
  assert.deepEqual(body.grant_types, ['authorization_code']);
  assert.deepEqual(body.response_types, ['code']);
  assert.equal(body.token_endpoint_auth_method, 'none');
  assert.equal(body.scope, 'firewalls:read metrics:read');
  assert.equal(body.client_name, 'Codex');
  const secondClient = await registerClient();
  assert.notEqual(secondClient, body.client_id);
});

test('dynamic registration defaults to aggregate scopes so detail requires explicit consent', async () => {
  installMockFetch();
  const response = await handleClientRegistrationRequest(
    new Request('https://mcp.test/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['http://127.0.0.1:1455/oauth/callback'],
      }),
    }),
    readConfig(),
  );
  const body = await response.json();
  assert.equal(response.status, 201);
  assert.equal(body.scope, 'firewalls:read metrics:read findings:read');
  assert.equal(body.scope.includes('payload:read'), false);
  assert.equal(body.scope.includes('trace:read'), false);
});

test('dynamic registration retains exact configured native, hosted, and loopback callbacks', async () => {
  installMockFetch();
  const nativeRedirectUri = 'cursor://anysphere.cursor-mcp/oauth/callback';
  const defaultScopes = 'firewalls:read metrics:read findings:read';
  const redirects = [
    nativeRedirectUri,
    'https://www.cursor.com/agents/mcp/oauth/callback',
    'http://localhost:8787/callback',
  ];
  process.env.MCP_OAUTH_ALLOWED_REDIRECT_URIS = redirects.slice(0, 2).join(',');

  const response = await handleClientRegistrationRequest(
    new Request('https://mcp.test/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: redirects }),
    }),
    readConfig(),
  );
  const body = await response.json();

  assert.equal(response.status, 201);
  assert.deepEqual(body.redirect_uris, redirects);
  assert.equal(body.scope, defaultScopes);

  const flow = await completeAuthorization(body.client_id, {
    redirectUri: nativeRedirectUri,
    scope: defaultScopes,
  });
  const callbackLocation = new URL(flow.callback.headers.get('location') ?? '');

  assert.equal(flow.authorization.status, 302);
  assert.equal(
    flow.upstreamAuthorization.searchParams.get('redirect_uri'),
    'https://mcp.test/oauth/callback',
  );
  assert.equal(flow.callback.status, 302);
  assert.equal(callbackLocation.protocol, 'cursor:');
  assert.equal(callbackLocation.hostname, 'anysphere.cursor-mcp');
  assert.equal(callbackLocation.pathname, '/oauth/callback');
  assert.equal(callbackLocation.searchParams.get('state'), 'codex-state');

  const token = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: body.client_id,
        code: flow.bridgeCode,
        redirect_uri: nativeRedirectUri,
        code_verifier: flow.verifier,
      }),
    }),
    readConfig(),
  );
  const tokenBody = await token.json();

  assert.equal(token.status, 200);
  assert.match(tokenBody.access_token, /^mcp_at_v1\./);
  assert.match(tokenBody.refresh_token, /^mcp_rt_v1\./);
  assert.equal(tokenBody.scope, defaultScopes);
});

const CLAUDE_CODE_CLIENT_METADATA = JSON.parse(
  readFileSync(new URL('./fixtures/claude-code-client-metadata.json', import.meta.url), 'utf8'),
) as { client_id: string };
const CLAUDE_CODE_REDIRECT_URI = 'http://localhost:43123/callback';

function serveClaudeCodeClientMetadata(overrides: Record<string, unknown> = {}) {
  setOAuthClientMetadataDependenciesForTests({
    resolve: async () => [{ address: '160.79.104.10', family: 4 }],
    request: async (url) => {
      assert.equal(url.toString(), CLAUDE_CODE_CLIENT_METADATA.client_id);
      return {
        status: 200,
        contentType: 'application/json',
        cacheControl: 'no-store',
        expires: null,
        date: null,
        age: null,
        body: new TextEncoder().encode(JSON.stringify({ ...CLAUDE_CODE_CLIENT_METADATA, ...overrides })),
      };
    },
  });
}

class RecordingOAuthClientProvider implements OAuthClientProvider {
  readonly authorizationUrls: URL[] = [];
  readonly clientMetadataUrl = CLAUDE_CODE_CLIENT_METADATA.client_id;
  readonly redirectUrl = CLAUDE_CODE_REDIRECT_URI;
  private information: StoredOAuthClientInformation | undefined;
  private storedTokens: StoredOAuthTokens | undefined;
  private verifier = '';

  get clientMetadata(): OAuthClientMetadata {
    return {
      client_name: 'Claude Code',
      redirect_uris: [this.redirectUrl],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    };
  }

  clientInformation() {
    return this.information;
  }

  saveClientInformation(information: StoredOAuthClientInformation) {
    this.information = information;
  }

  tokens() {
    return this.storedTokens;
  }

  saveTokens(tokens: StoredOAuthTokens) {
    this.storedTokens = tokens;
  }

  redirectToAuthorization(authorizationUrl: URL) {
    this.authorizationUrls.push(authorizationUrl);
  }

  saveCodeVerifier(verifier: string) {
    this.verifier = verifier;
  }

  codeVerifier() {
    return this.verifier;
  }
}

function challengedScope(response: Response): string {
  return /scope="([^"]*)"/.exec(response.headers.get('www-authenticate') ?? '')?.[1] ?? '';
}

function sortedScopes(value: string | null | undefined): string[] {
  return (value ?? '').split(' ').filter((scope) => scope && scope !== 'offline_access').sort();
}

async function toolCallChallenge(name: string, grantedScopes: string[]): Promise<Response> {
  return handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${mcpAccessToken('public', grantedScopes, `scope-contract-${name}`)}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name, arguments: {} },
    }),
  }));
}

async function advertisedScopeSets(): Promise<Map<string, string | null>> {
  const scopeSets = new Map<string, string | null>([['scope omitted', null]]);
  const unauthenticated = await handleMcpRequest(new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  }));
  assert.equal(unauthenticated.status, 401);
  scopeSets.set('401 challenge', challengedScope(unauthenticated));
  const resourceMetadata = await (await fetch('https://mcp.test/.well-known/oauth-protected-resource/mcp')).json();
  scopeSets.set('protected resource scopes_supported', resourceMetadata.scopes_supported.join(' '));
  const serverMetadata = await (await fetch('https://mcp.test/.well-known/oauth-authorization-server')).json();
  scopeSets.set('authorization server scopes_supported', serverMetadata.scopes_supported.join(' '));

  const { client } = await connectedClient();
  const { tools } = await client.listTools();
  await client.close();
  for (const tool of tools) {
    const ungranted = await toolCallChallenge(tool.name, []);
    assert.equal(ungranted.status, 403, `${tool.name} must require a scope`);
    scopeSets.set(`${tool.name} challenge without grant`, challengedScope(ungranted));
    const required = challengedScope(ungranted).split(' ');
    if (required.every((scope) => DEFAULT_AUTHORIZATION_SCOPES.some((granted) => granted === scope))) continue;
    const stepUp = await toolCallChallenge(tool.name, [...DEFAULT_AUTHORIZATION_SCOPES]);
    assert.equal(stepUp.status, 403);
    scopeSets.set(`${tool.name} step-up from default grant`, challengedScope(stepUp));
  }
  return scopeSets;
}

test('every scope set the server advertises or challenges authorizes clients that declared no scope', async () => {
  installMockFetch();
  upstreamGrantedScope = undefined;
  const scopeSets = await advertisedScopeSets();
  assert.ok([...scopeSets.keys()].some((source) => source === 'get_finding step-up from default grant'));
  serveClaudeCodeClientMetadata();
  const clients = [
    {
      name: 'Claude Code CIMD',
      clientId: CLAUDE_CODE_CLIENT_METADATA.client_id,
      redirectUri: CLAUDE_CODE_REDIRECT_URI,
    },
    {
      name: 'DCR without scope',
      clientId: await registerClient(['http://127.0.0.1:1455/oauth/callback'], null),
      redirectUri: 'http://127.0.0.1:1455/oauth/callback',
    },
  ];
  const failures: string[] = [];
  for (const client of clients) {
    for (const [source, scope] of scopeSets) {
      const expected = sortedScopes(scope ?? DEFAULT_AUTHORIZATION_SCOPES.join(' '));
      const flow = await completeAuthorization(client.clientId, {
        redirectUri: client.redirectUri,
        scope,
      });
      if (flow.upstreamAuthorization.origin !== 'https://tenant.example.auth0.com') {
        failures.push(`${client.name} / ${source}: authorize returned ${flow.upstreamAuthorization}`);
        continue;
      }
      const token = await handleTokenRequest(
        new Request('https://mcp.test/oauth/token', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: client.clientId,
            code: flow.bridgeCode,
            redirect_uri: client.redirectUri,
            code_verifier: flow.verifier,
          }),
        }),
        readConfig(),
      );
      const body = await token.json();
      if (token.status !== 200 || sortedScopes(body.scope).join(' ') !== expected.join(' ')) {
        failures.push(`${client.name} / ${source}: token ${token.status} ${JSON.stringify(body)}`);
      }
    }
  }
  assert.deepEqual(failures, []);
});

test('undeclared clients still cannot request scopes the resource does not support', async () => {
  installMockFetch();
  serveClaudeCodeClientMetadata();
  const dcrClientId = await registerClient(['http://127.0.0.1:1455/oauth/callback'], null);
  for (const [clientId, redirectUri, resource, scope] of [
    [CLAUDE_CODE_CLIENT_METADATA.client_id, CLAUDE_CODE_REDIRECT_URI, 'https://mcp.test/mcp', 'findings:read admin:write'],
    [dcrClientId, 'http://127.0.0.1:1455/oauth/callback', 'https://mcp.test/mcp', 'findings:read offline_access'],
    [dcrClientId, 'http://127.0.0.1:1455/oauth/callback', 'https://mcp.test/admin/mcp', 'firewalls:read findings:read'],
  ]) {
    const flow = await completeAuthorization(clientId, { redirectUri, resource, scope });
    assert.equal(flow.upstreamAuthorization.searchParams.get('error'), 'invalid_scope', `${scope} at ${resource}`);
  }

  const adminDefault = await completeAuthorization(dcrClientId, {
    resource: 'https://mcp.test/admin/mcp',
    scope: null,
  });
  assert.equal(adminDefault.upstreamAuthorization.origin, 'https://tenant.example.auth0.com');
  assert.equal(adminDefault.upstreamAuthorization.searchParams.get('scope'), 'firewalls:read offline_access');
});

test('declared client scope remains a ceiling for authorization and step-up', async () => {
  installMockFetch();
  const clientId = await registerClient(
    ['http://127.0.0.1:1455/oauth/callback'],
    'firewalls:read metrics:read findings:read',
  );
  const omitted = await completeAuthorization(clientId, { scope: null });
  assert.equal(
    omitted.upstreamAuthorization.searchParams.get('scope'),
    'firewalls:read metrics:read findings:read offline_access',
  );
  const detail = await completeAuthorization(clientId, {
    scope: 'firewalls:read metrics:read findings:read findings:detail payload:read',
  });
  assert.equal(detail.upstreamAuthorization.searchParams.get('error'), 'invalid_scope');
});

test('OAuth interop probe authorizes every client and advertised scope combination', async () => {
  installMockFetch();
  serveClaudeCodeClientMetadata();
  assert.equal(CLAUDE_CODE_CLIENT_ID, CLAUDE_CODE_CLIENT_METADATA.client_id);
  const result = await probeOAuthInterop('https://mcp.test/mcp');
  assert.deepEqual(result.failures, []);
  assert.equal(result.checked, 2 * (4 + 7));
});

test('OAuth interop probe reports each refused client and scope combination', async () => {
  installMockFetch();
  serveClaudeCodeClientMetadata({ scope: 'firewalls:read metrics:read findings:read' });
  const result = await probeOAuthInterop('https://mcp.test/mcp');
  assert.deepEqual(result.failures, [
    '401 challenge',
    'protected resource scopes_supported',
    'authorization server scopes_supported',
    'single scope findings:detail',
    'single scope payload:read',
    'single scope trace:read',
    'single scope conversations:read',
  ].map((source) => `${CLAUDE_CODE_CLIENT_ID} / ${source}: invalid_scope: `
    + 'Requested scopes must be registered and supported by Silmaril.'));
});

test('OAuth interop probe fails when CIMD clients are configured but CIMD is not advertised', async () => {
  installMockFetch();
  const withoutCimd: typeof globalThis.fetch = async (input, init) => {
    const response = await globalThis.fetch(input, init);
    if (!String(input).endsWith('/.well-known/oauth-authorization-server')) return response;
    const metadata = await response.json();
    delete metadata.client_id_metadata_document_supported;
    return Response.json(metadata);
  };
  const result = await probeOAuthInterop('https://mcp.test/mcp', { fetch: withoutCimd });
  assert.deepEqual(result.failures, [
    `${CLAUDE_CODE_CLIENT_ID}: authorization server does not advertise client_id_metadata_document_supported`,
  ]);
  assert.equal(result.checked, 4 + 7 + 1);
});

test('MCP SDK sign-in without a challenge requests advertised scopes through Claude Code CIMD', async () => {
  installMockFetch();
  serveClaudeCodeClientMetadata();
  upstreamGrantedScope = undefined;
  const provider = new RecordingOAuthClientProvider();

  assert.equal(await auth(provider, { serverUrl: 'https://mcp.test/mcp' }), 'REDIRECT');
  const [authorizationUrl] = provider.authorizationUrls;
  assert.equal(authorizationUrl.searchParams.get('client_id'), CLAUDE_CODE_CLIENT_METADATA.client_id);
  const resourceMetadata = await (await fetch('https://mcp.test/.well-known/oauth-protected-resource/mcp')).json();
  assert.deepEqual(
    sortedScopes(authorizationUrl.searchParams.get('scope')),
    sortedScopes(resourceMetadata.scopes_supported.join(' ')),
  );

  const flow = await followAuthorization(authorizationUrl);
  assert.equal(flow.upstreamAuthorization.origin, 'https://tenant.example.auth0.com', flow.upstreamAuthorization.toString());
  assert.equal(await auth(provider, {
    serverUrl: 'https://mcp.test/mcp',
    authorizationCode: flow.callbackLocation?.searchParams.get('code') ?? '',
    iss: flow.callbackLocation?.searchParams.get('iss') ?? undefined,
  }), 'AUTHORIZED');
  assert.deepEqual(
    sortedScopes(provider.tokens()?.scope),
    sortedScopes(resourceMetadata.scopes_supported.join(' ')),
  );
});

function claudeCodeSdkHarness() {
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  process.env.MCP_RATE_LIMIT_BURST = '20';
  installMockFetch();
  serveClaudeCodeClientMetadata();
  const provider = new RecordingOAuthClientProvider();
  const transport = () => new StreamableHTTPClientTransport(new URL('https://mcp.test/mcp'), {
    authProvider: provider,
    requestInit: { headers: { origin: 'https://codex.test' } },
    fetch: globalThis.fetch,
  });
  const client = () => new Client({ name: 'claude-code', version: '0.0.0' }, legacyClientOptions());
  const approveLatest = async (pending: StreamableHTTPClientTransport) => {
    const flow = await followAuthorization(provider.authorizationUrls.at(-1)!);
    assert.equal(flow.upstreamAuthorization.origin, 'https://tenant.example.auth0.com', flow.upstreamAuthorization.toString());
    await pending.finishAuth(
      flow.callbackLocation?.searchParams.get('code') ?? '',
      flow.callbackLocation?.searchParams.get('iss') ?? undefined,
    );
  };
  const signIn = async () => {
    const pending = transport();
    await assert.rejects(client().connect(pending), UnauthorizedError);
    const resourceMetadata = await (await fetch('https://mcp.test/.well-known/oauth-protected-resource/mcp')).json();
    assert.deepEqual(
      sortedScopes(provider.authorizationUrls[0].searchParams.get('scope')),
      sortedScopes(resourceMetadata.scopes_supported.join(' ')),
    );
    await approveLatest(pending);
  };
  const getFinding = (connected: Client) => connected.callTool({
    name: 'get_finding',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      finding_id: 'qa-find-001',
      reason: 'Investigating alert evidence citation.',
    },
  });
  return { provider, transport, client, approveLatest, signIn, getFinding };
}

test('MCP SDK signs a Claude Code CIMD grant in at every advertised scope from the first challenge', async () => {
  const harness = claudeCodeSdkHarness();
  upstreamGrantedScope = undefined;
  await harness.signIn();

  const client = harness.client();
  await client.connect(harness.transport());
  const detail = await harness.getFinding(client);
  assert.equal(detail.isError, undefined, JSON.stringify(detail.structuredContent));
  assert.equal(harness.provider.authorizationUrls.length, 1);
  await client.close();
});

test('MCP SDK steps a narrower Claude Code CIMD grant up to finding detail', async () => {
  const harness = claudeCodeSdkHarness();
  upstreamGrantedScope = `${DEFAULT_AUTHORIZATION_SCOPES.join(' ')} offline_access`;
  await harness.signIn();
  upstreamGrantedScope = undefined;

  const stepUp = harness.transport();
  const client = harness.client();
  await client.connect(stepUp);
  await assert.rejects(harness.getFinding(client), UnauthorizedError);
  assert.equal(harness.provider.authorizationUrls.length, 2);
  assert.deepEqual(
    sortedScopes(harness.provider.authorizationUrls[1].searchParams.get('scope')),
    sortedScopes(`${DEFAULT_AUTHORIZATION_SCOPES.join(' ')} findings:detail payload:read`),
  );
  await harness.approveLatest(stepUp);
  await client.close();

  const detailClient = harness.client();
  await detailClient.connect(harness.transport());
  const detail = await harness.getFinding(detailClient);
  assert.equal(detail.isError, undefined, JSON.stringify(detail.structuredContent));
  const list = await detailClient.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(list.isError, undefined, JSON.stringify(list.structuredContent));
  await detailClient.close();
});

test('hosted callback completes authorization, token, refresh, and authenticated MCP use', async () => {
  installMockFetch();
  const redirectUri = 'https://search.clickup-prod.com/connect/mcp';
  const defaultScopes = 'firewalls:read metrics:read findings:read';
  process.env.MCP_OAUTH_ALLOWED_REDIRECT_URIS = redirectUri;
  const registration = await handleClientRegistrationRequest(
    new Request('https://mcp.test/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: [redirectUri],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
        client_name: 'ClickUp MCP',
      }),
    }),
    readConfig(),
  );
  const registrationBody = await registration.json();
  const clientId = registrationBody.client_id;
  assert.equal(registration.status, 201);
  assert.equal(registrationBody.scope, defaultScopes);
  const flow = await completeAuthorization(clientId, {
    redirectUri,
    scope: defaultScopes,
  });
  const callbackLocation = new URL(flow.callback.headers.get('location') ?? '');

  const token = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: flow.bridgeCode,
        redirect_uri: redirectUri,
        code_verifier: flow.verifier,
      }),
    }),
    readConfig(),
  );
  const tokenBody = await token.json();

  assert.equal(flow.authorization.status, 302);
  assert.equal(
    flow.upstreamAuthorization.searchParams.get('scope'),
    `${defaultScopes} offline_access`,
  );
  assert.equal(flow.callback.status, 302);
  assert.equal(callbackLocation.origin, 'https://search.clickup-prod.com');
  assert.equal(callbackLocation.pathname, '/connect/mcp');
  assert.equal(callbackLocation.searchParams.get('state'), 'codex-state');
  assert.equal(token.status, 200);
  assert.match(tokenBody.access_token, /^mcp_at_v1\./);
  assert.match(tokenBody.refresh_token, /^mcp_rt_v1\./);
  assert.equal(tokenBody.scope, defaultScopes);

  const refresh = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: clientId,
        refresh_token: tokenBody.refresh_token,
      }),
    }),
    readConfig(),
  );
  assert.equal(refresh.status, 200);
  const refreshBody = await refresh.json();
  assert.match(refreshBody.refresh_token, /^mcp_rt_v1\./);
  assert.equal(refreshBody.scope, defaultScopes);

  const { client } = await connectedClient(tokenBody.access_token);
  const tools = await client.listTools();
  assert.ok(tools.tools.some((tool) => tool.name === 'list_firewalls'));
  for (const name of ['list_firewalls', 'get_metrics', 'get_finding_totals']) {
    const result = await client.callTool({ name, arguments: {} });
    assert.equal(
      result.isError,
      undefined,
      `${name} should succeed with default aggregate scopes: ${JSON.stringify(result.structuredContent)}`,
    );
  }
});

test('redirect policy removal revokes signed registration at every OAuth endpoint but not access tokens', async () => {
  installMockFetch();
  const redirectUri = 'https://search.clickup-prod.com/connect/mcp';
  process.env.MCP_OAUTH_ALLOWED_REDIRECT_URIS = redirectUri;
  const clientId = await registerClient([redirectUri], 'firewalls:read metrics:read');

  const authorizationParams = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: 'firewalls:read metrics:read',
    resource: 'https://mcp.test/mcp',
    code_challenge: TEST_CODE_CHALLENGE,
    code_challenge_method: 'S256',
  });
  const authorization = await handleAuthorizationRequest(
    new Request(`https://mcp.test/oauth/authorize?${authorizationParams}`),
    readConfig(),
  );
  const bridgeState = new URL(authorization.headers.get('location') ?? '').searchParams.get('state') ?? '';
  const callback = await handleOAuthCallbackRequest(
    new Request('https://mcp.test/oauth/callback?' + new URLSearchParams({
      code: 'auth0-code',
      state: bridgeState,
    })),
    readConfig(),
  );
  const bridgeCode = new URL(callback.headers.get('location') ?? '').searchParams.get('code') ?? '';
  const token = await handleTokenRequest(
    new Request('https://mcp.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: bridgeCode,
        redirect_uri: redirectUri,
        code_verifier: TEST_CODE_VERIFIER,
      }),
    }),
    readConfig(),
  );
  const tokenBody = await token.json();
  assert.equal(token.status, 200);
  tokenCalls = [];
  delete process.env.MCP_OAUTH_ALLOWED_REDIRECT_URIS;

  const removedAuthorization = await handleAuthorizationRequest(
    new Request(`https://mcp.test/oauth/authorize?${authorizationParams}`),
    readConfig(),
  );
  assert.equal(removedAuthorization.status, 400);
  assert.equal((await removedAuthorization.json()).error, 'invalid_request');

  const removedCallback = await handleOAuthCallbackRequest(
    new Request('https://mcp.test/oauth/callback?' + new URLSearchParams({
      code: 'auth0-code',
      state: bridgeState,
    })),
    readConfig(),
  );
  assert.equal(removedCallback.status, 400);
  assert.equal((await removedCallback.json()).error_description, 'Invalid OAuth bridge state.');

  for (const params of [
    new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: clientId,
      code: bridgeCode,
      redirect_uri: redirectUri,
      code_verifier: TEST_CODE_VERIFIER,
    }),
    new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: clientId,
      refresh_token: tokenBody.refresh_token,
    }),
  ]) {
    const denied = await handleTokenRequest(
      new Request('https://mcp.test/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: params,
      }),
      readConfig(),
    );
    assert.equal(denied.status, 400);
    assert.equal((await denied.json()).error, 'invalid_client');
  }
  assert.equal(tokenCalls.length, 0);

  const { client } = await connectedClient(tokenBody.access_token);
  assert.ok((await client.listTools()).tools.length > 0);
});

test('dynamic client registration rejects callbacks authorize would reject', async () => {
  installMockFetch();
  const allowed = 'https://www.cursor.com/agents/mcp/oauth/callback';
  process.env.MCP_OAUTH_ALLOWED_REDIRECT_URIS = allowed;
  const cases = [
    ['https://client.example/callback'],
    ['https://cursor.com/agents/mcp/oauth/callback'],
    ['https://www.cursor.com/agents/mcp/oauth/other'],
    ['https://www.cursor.com:444/agents/mcp/oauth/callback'],
    ['https://www.cursor.com/agents/mcp/oauth/callback?source=test'],
    ['https://WWW.cursor.com/agents/mcp/oauth/callback'],
    ['https://www.cursor.com/agents/mcp/oauth/callback/'],
    ['https://www.cursor.com/agents/mcp/oauth/callback#'],
    ['https://user@www.cursor.com/agents/mcp/oauth/callback'],
    [allowed, 'https://unapproved.example/callback'],
  ];

  for (const redirectUris of cases) {
    const response = await handleClientRegistrationRequest(
      new Request('https://mcp.test/oauth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          redirect_uris: redirectUris,
          grant_types: ['authorization_code'],
          response_types: ['code'],
        }),
      }),
      readConfig(),
    );
    const body = await response.json();

    assert.equal(response.status, 400);
    assert.equal(body.error, 'invalid_client_metadata');
    assert.equal(
      body.error_description,
      'redirect_uris must contain only safe HTTP loopback URLs or exact configured callback URLs.',
    );
  }
});

test('dynamic client registration rejects unsupported OAuth capabilities', async () => {
  installMockFetch();

  const cases: Array<[Record<string, unknown>, string]> = [
    [{ grant_types: ['client_credentials'], response_types: ['code'] }, 'grant_types must only include authorization_code, refresh_token.'],
    [{ grant_types: ['authorization_code'], response_types: ['token'] }, 'response_types must only include code.'],
    [{
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'client_secret_basic',
    }, 'token_endpoint_auth_method must be none.'],
  ];

  for (const [metadata, expectedDescription] of cases) {
    const response = await handleClientRegistrationRequest(
      new Request('https://mcp.test/oauth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          redirect_uris: ['http://127.0.0.1:1455/oauth/callback'],
          ...metadata,
        }),
      }),
      readConfig(),
    );
    const body = await response.json();

    assert.equal(response.status, 400);
    assert.equal(body.error, 'invalid_client_metadata');
    assert.equal(body.error_description, expectedDescription);
  }
});

test('OAuth metadata ignores request-controlled forwarded host headers', async () => {
  installMockFetch();

  const response = await handleProtectedResourceMetadataRequest(
    new Request('https://mcp.test/.well-known/oauth-protected-resource/mcp', {
      headers: {
        'x-forwarded-host': 'attacker.example',
        'x-forwarded-proto': 'https',
      },
    }),
    readConfig(),
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.resource, 'https://mcp.test/mcp');
  assert.equal(body.resource.includes('attacker.example'), false);
});

test('caches firewall-ui public OAuth config briefly and revalidates after expiry/reset', async () => {
  installMockFetch();
  const config = readConfig();

  const first = await getFirewallMcpPublicConfig(config);
  publicConfigOverride = { enabled: false };

  assert.equal(first.audience, 'https://silmaril.security/firewall-ui/mcp-test');
  assert.equal((await getFirewallMcpPublicConfig(config)).enabled, true);
  resetFirewallMcpPublicConfigCacheForTests();
  await assert.rejects(
    () => getFirewallMcpPublicConfig(config),
    /firewall-ui MCP API is disabled/,
  );
  const configCalls = upstreamCalls.filter((call) =>
    new URL(call.url).pathname === '/api/mcp/v1/config');
  assert.equal(configCalls.length, 2);
  assert.equal(configCalls[0].authorization, null);
  assert.equal(configCalls[1].authorization, null);
});

test('rejects disabled firewall-ui public OAuth config without caching it', async () => {
  installMockFetch();
  publicConfigOverride = { enabled: false };
  const config = readConfig();

  await assert.rejects(
    () => getFirewallMcpPublicConfig(config),
    /firewall-ui MCP API is disabled/,
  );

  publicConfigOverride = {};
  const recovered = await getFirewallMcpPublicConfig(config);
  assert.equal(recovered.enabled, true);
});

test('uses audience as resource for older firewall-ui public config responses', async () => {
  installMockFetch();
  publicConfigOverride = {
    resource: undefined,
    audience: 'https://silmaril.security/firewall-ui/mcp-legacy',
  };

  const config = await getFirewallMcpPublicConfig(readConfig());

  assert.equal(config.audience, 'https://silmaril.security/firewall-ui/mcp-legacy');
  assert.equal(config.resource, 'https://silmaril.security/firewall-ui/mcp-legacy');
});

test('finding tools forward owner, triage, and metadata filters to firewall-ui endpoints', async () => {
  const { client } = await connectedClient();
  const metadata = [
    { key: 'stage', value: 'prod' },
    { key: 'silmaril.request_id', value: 'req-123' },
  ];

  const totals = await client.callTool({
    name: 'get_finding_totals',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      range: '1d',
      triage: 'false_positive',
      owner: ' Payments-Agent ',
      metadata,
    },
  });
  assert.equal(totals.isError, undefined);
  assert.equal((totals.structuredContent as { totals: { blocked: number } }).totals.blocked, 3);
  let lastUrl = new URL(upstreamCalls.at(-1)?.url ?? '');
  assert.equal(lastUrl.pathname, '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/totals');
  assert.equal(lastUrl.searchParams.get('triage'), 'false_positive');
  assert.equal(lastUrl.searchParams.get('apiKeyOwner'), 'Payments-Agent');
  assert.equal(lastUrl.searchParams.get('apiKeyOwnerMode'), 'trusted_alias');
  assert.deepEqual(lastUrl.searchParams.getAll('meta'), ['stage=prod', 'silmaril.request_id=req-123']);

  const findings = await client.callTool({
    name: 'list_findings',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      triage: 'true_positive',
      owner: 'payments-agent',
      metadata,
      pageSize: 25,
    },
  });
  assert.equal(findings.isError, undefined);
  lastUrl = new URL(upstreamCalls.at(-1)?.url ?? '');
  assert.equal(lastUrl.pathname, '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings');
  assert.equal(lastUrl.searchParams.get('triage'), 'true_positive');
  assert.equal(lastUrl.searchParams.get('apiKeyOwner'), 'payments-agent');
  assert.equal(lastUrl.searchParams.get('apiKeyOwnerMode'), 'trusted_alias');
  assert.deepEqual(lastUrl.searchParams.getAll('meta'), ['stage=prod', 'silmaril.request_id=req-123']);

  const grouped = await client.callTool({
    name: 'group_findings',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      by: 'hook',
      triage: 'false_positive',
      owner: 'payments-agent',
      metadata,
    },
  });
  assert.equal(grouped.isError, undefined);
  lastUrl = new URL(upstreamCalls.at(-1)?.url ?? '');
  assert.equal(lastUrl.pathname, '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/group');
  assert.equal(lastUrl.searchParams.get('by'), 'hook');
  assert.equal(lastUrl.searchParams.get('triage'), 'false_positive');
  assert.equal(lastUrl.searchParams.get('apiKeyOwner'), 'payments-agent');
  assert.equal(lastUrl.searchParams.get('apiKeyOwnerMode'), 'trusted_alias');
  assert.deepEqual(lastUrl.searchParams.getAll('meta'), ['stage=prod', 'silmaril.request_id=req-123']);
});

test('finding tools forward an open riskClass filter to firewall-ui endpoints', async () => {
  process.env.MCP_RATE_LIMIT_BURST = '100';
  const { client } = await connectedClient();
  const forwarded = () => new URL(upstreamCalls.at(-1)?.url ?? '').searchParams.getAll('riskClass');

  const totals = await client.callTool({
    name: 'get_finding_totals',
    arguments: { firewall_id: 'tenant-a-prod-us-west-2', riskClass: 'refund_fraud' },
  });
  assert.equal(totals.isError, undefined);
  assert.deepEqual(forwarded(), ['refund_fraud']);

  const findings = await client.callTool({
    name: 'list_findings',
    arguments: { firewall_id: 'tenant-a-prod-us-west-2', riskClass: ['constructor', 'secret_exposure'] },
  });
  assert.equal(findings.isError, undefined);
  assert.deepEqual(forwarded(), ['constructor', 'secret_exposure']);

  const grouped = await client.callTool({
    name: 'group_findings',
    arguments: { firewall_id: 'tenant-a-prod-us-west-2', by: 'class', riskClass: ['refund_fraud'] },
  });
  assert.equal(grouped.isError, undefined);
  assert.deepEqual(forwarded(), ['refund_fraud']);

  const before = upstreamCalls.length;
  const byTriage = await client.callTool({
    name: 'group_findings',
    arguments: { firewall_id: 'tenant-a-prod-us-west-2', by: 'triage', riskClass: 'refund_fraud' },
  });
  assert.equal(byTriage.isError, undefined);
  const triageCalls = upstreamCalls.slice(before).filter((call) => new URL(call.url).pathname.endsWith('/findings/totals'));
  assert.equal(triageCalls.length, 3);
  for (const call of triageCalls) {
    assert.deepEqual(new URL(call.url).searchParams.getAll('riskClass'), ['refund_fraud']);
  }
});

const riskClassSentinels = [
  'clean', 'unknown', 'benign', 'unknown_detection', 'untriaged_detection',
  'guardrail_allowed', 'guardrail_blocked', 'guardrail_would_block', 'guardrail_held',
];

test('riskClass accepts only outcome slugs', async () => {
  process.env.MCP_RATE_LIMIT_BURST = '100';
  const { client } = await connectedClient();

  for (const riskClass of ['Refund_fraud', 'refund-fraud', '_refund', '', 'x'.repeat(65), [], Array(33).fill('refund_fraud'), ...riskClassSentinels, ['refund_fraud', 'guardrail_blocked']]) {
    for (const name of ['list_findings', 'get_finding_totals', 'group_findings']) {
      const result = await client.callTool({
        name,
        arguments: {
          firewall_id: 'tenant-a-prod-us-west-2',
          ...(name === 'group_findings' ? { by: 'class' } : {}),
          riskClass,
        },
      });
      assert.equal(result.isError, true, `${name} accepted ${JSON.stringify(riskClass).slice(0, 40)}`);
    }
  }
});

test('riskClass accepts the longest slug and the longest list, and forwards them', async () => {
  process.env.MCP_RATE_LIMIT_BURST = '100';
  const { client } = await connectedClient();
  const longest = `a${'b'.repeat(63)}`;
  const fullList = Array.from({ length: 32 }, (_, index) => `rule_${index}`);
  const base = '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2';
  const calls: Array<[string, Record<string, string>, string[]]> = [
    ['list_findings', {}, [`${base}/findings`]],
    ['get_finding_totals', {}, [`${base}/findings/totals`]],
    ['group_findings', { by: 'class' }, [`${base}/findings/group`]],
    ['group_findings', { by: 'triage' }, Array(3).fill(`${base}/findings/totals`)],
  ];

  for (const riskClass of [longest, fullList]) {
    for (const [name, extra, paths] of calls) {
      const before = upstreamCalls.length;
      const result = await client.callTool({
        name,
        arguments: { firewall_id: 'tenant-a-prod-us-west-2', ...extra, riskClass },
      });
      const label = `${name} ${JSON.stringify(extra)} ${JSON.stringify(riskClass).slice(0, 40)}`;
      assert.equal(result.isError, undefined, `${label} refused`);
      const made = upstreamCalls.slice(before).map((call) => new URL(call.url))
        .filter((url) => url.pathname.startsWith(`${base}/findings`));
      assert.deepEqual(made.map((url) => url.pathname), paths, `${label} upstream calls`);
      for (const url of made) {
        assert.deepEqual(url.searchParams.getAll('riskClass'), [riskClass].flat(), `${label} forwarded`);
      }
    }
  }
});

test('tools/list names the refused riskClass values and no riskClass on list_suspicious_users', async () => {
  const { client } = await connectedClient();
  const tools = await client.listTools();
  for (const name of ['list_findings', 'get_finding_totals', 'group_findings']) {
    const schema = tools.tools.find((tool) => tool.name === name)?.inputSchema as {
      properties?: { riskClass?: { description?: string; anyOf?: Array<Record<string, unknown> & { items?: Record<string, unknown> }> } };
    };
    const riskClass = schema.properties?.riskClass;
    for (const sentinel of riskClassSentinels) {
      assert.match(riskClass?.description ?? '', new RegExp(`\\b${sentinel}\\b`), `${name} names ${sentinel}`);
    }
    const branches = (riskClass?.anyOf ?? []).map((branch) => branch.items ?? branch);
    assert.equal(branches.length, 2, `${name} riskClass branches`);
    const list = (riskClass?.anyOf ?? []).find((branch) => branch.items);
    assert.deepEqual(
      { ...list, items: undefined },
      { type: 'array', minItems: 1, maxItems: 32, items: undefined },
      `${name} riskClass list bounds`,
    );
    for (const branch of branches) {
      assert.deepEqual(
        Object.keys(branch).sort(),
        ['pattern', 'type'],
        `${name} riskClass keeps to keywords every client accepts`,
      );
      assert.equal(branch.pattern, '^[a-z][a-z0-9_]{0,63}$', `${name} riskClass pattern`);
    }
  }
  const suspicious = tools.tools.find((tool) => tool.name === 'list_suspicious_users');
  assert.match(suspicious?.description ?? '', /no riskClass or owner filter/);
  const suspiciousSchema = tools.tools.find(
    (tool) => tool.name === 'list_suspicious_users',
  )?.inputSchema as { properties?: Record<string, unknown> };
  assert.equal(suspiciousSchema.properties?.riskClass, undefined);

  const ignored = await client.callTool({
    name: 'list_suspicious_users',
    arguments: { firewall_id: 'tenant-a-prod-us-west-2', riskClass: 'refund_fraud', owner: 'payments-agent' },
  });
  assert.equal(ignored.isError, undefined);
  const suspiciousCall = new URL(upstreamCalls.at(-1)?.url ?? '');
  assert.equal(suspiciousCall.pathname, '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/users/suspicious');
  assert.deepEqual(suspiciousCall.searchParams.getAll('riskClass'), []);
  assert.deepEqual(suspiciousCall.searchParams.getAll('apiKeyOwner'), []);
  assert.deepEqual(suspiciousCall.searchParams.getAll('apiKeyOwnerMode'), []);
});

test('custom outcome findings keep their kind and evaluated prompts through get_finding and get_investigation_packet', async () => {
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  const { client } = await connectedClient();
  const expected = {
    risk_class: 'refund_fraud',
    outcome_kind: 'custom',
    outcomes: { refund_fraud: 'Fabricated non-delivery claims or altered receipts.' },
  };

  const finding = await client.callTool({
    name: 'get_finding',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      finding_id: 'qa-custom-001',
      reason: 'Checking the evaluated custom rule prompt.',
    },
  });
  assert.equal(finding.isError, undefined);
  assert.deepEqual(
    (finding.structuredContent as { finding: Record<string, unknown> }).finding,
    { evidence_id: 'tenant-a-prod-us-west-2:qa-custom-001', ...expected, outcomes_sha256: null },
  );

  const packet = await client.callTool({
    name: 'get_investigation_packet',
    arguments: { firewall_id: 'tenant-a-prod-us-west-2', finding_id: 'qa-custom-001' },
  });
  assert.equal(packet.isError, undefined);
  const packetContent = packet.structuredContent as {
    finding: Record<string, unknown>;
    nearby_metrics: unknown;
    trace: unknown;
  };
  assert.deepEqual(
    packetContent.finding,
    { evidence_id: 'tenant-a-prod-us-west-2:qa-custom-001', ...expected, outcomes_sha256: null },
  );
  assert.deepEqual(packetContent.nearby_metrics, { invocations: 4 });
  assert.deepEqual(packetContent.trace, { available: false });
});

test('finding owner selector is one non-empty string and is not exposed elsewhere', async () => {
  const { client } = await connectedClient();

  for (const owner of ['', ['owner-a', 'owner-b'], 'x'.repeat(321)]) {
    const result = await client.callTool({
      name: 'list_findings',
      arguments: {
        firewall_id: 'tenant-a-prod-us-west-2',
        owner,
      },
    });
    assert.equal(result.isError, true);
  }

  const tools = await client.listTools();
  for (const name of ['list_findings', 'get_finding_totals', 'group_findings']) {
    const schema = tools.tools.find((tool) => tool.name === name)?.inputSchema as {
      properties?: Record<string, unknown>;
    };
    assert.ok(schema.properties?.owner);
  }
  const suspiciousSchema = tools.tools.find(
    (tool) => tool.name === 'list_suspicious_users',
  )?.inputSchema as { properties?: Record<string, unknown> };
  assert.equal(suspiciousSchema.properties?.owner, undefined);
});

test('list_suspicious_users forwards category filters and preserves correlation diagnostics', async () => {
  const { client } = await connectedClient();
  const metadata = [{ key: 'stage', value: 'prod' }];

  const result = await client.callTool({
    name: 'list_suspicious_users',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      range: '30d',
      categories: ['model_distillation', 'nsfw_content_abuse'],
      minFindings: 2,
      limit: 10,
      candidateLimit: 2000,
      lookbackCandidateLimit: 5000,
      metadata,
    },
  });

  assert.equal(result.isError, undefined);
  const body = result.structuredContent as {
    filters: {
      abuse_categories: string[];
      candidate_limit: number;
      lookback_candidate_limit: number;
    };
    users: Array<{
      user_id_kind: string;
      primary_abuse_category: string;
      abuse_category_counts: Record<string, number>;
      findings: { suspicious: number; true_positive?: number };
      suspicious_score_percent: number;
      top_finding_score_percent: number;
      account_farming?: unknown;
      suspicious_score?: unknown;
      top_score?: unknown;
      bot_farming: {
        score_percent: number;
        max_possible_score_percent: number;
        signals: Record<string, { available: boolean; score?: number | null; score_percent: number | null; level: string }>;
      };
      evidence_handles: Array<{ evidence_id: string; score?: number; finding_score_percent: number }>;
    }>;
    diagnostics: { missing_identity_counts: Record<string, number> };
    received_category: string[];
  };
  assert.deepEqual(body.filters.abuse_categories, ['model_distillation', 'nsfw_content_abuse']);
  assert.equal(body.filters.candidate_limit, 2000);
  assert.equal(body.filters.lookback_candidate_limit, 5000);
  assert.equal(body.users[0].user_id_kind, 'metadata.userId');
  assert.equal(body.users[0].primary_abuse_category, 'model_distillation');
  assert.equal(body.users[0].abuse_category_counts.nsfw_content_abuse, 1);
  assert.equal(body.users[0].suspicious_score_percent, 84);
  assert.equal(body.users[0].top_finding_score_percent, 91);
  assert.equal(body.users[0].suspicious_score, undefined);
  assert.equal(body.users[0].top_score, undefined);
  assert.equal(body.users[0].account_farming, undefined);
  assert.equal(body.users[0].findings.suspicious, 2);
  assert.equal(body.users[0].findings.true_positive, undefined);
  assert.equal(body.users[0].bot_farming.signals.shared_ja4_fingerprint.available, false);
  assert.equal(body.users[0].bot_farming.signals.shared_ja4_fingerprint.score, undefined);
  assert.equal(body.users[0].bot_farming.signals.shared_ja4_fingerprint.score_percent, null);
  assert.equal(body.users[0].bot_farming.signals.shared_ja4_fingerprint.level, 'unavailable');
  assert.ok(body.users[0].bot_farming.score_percent < body.users[0].bot_farming.max_possible_score_percent);
  assert.equal(body.diagnostics.missing_identity_counts.ja4, 2);
  assert.equal(body.users[0].evidence_handles[0].evidence_id, 'tenant-a-prod-us-west-2:qa-risk-find-001');
  assert.equal(body.users[0].evidence_handles[0].score, undefined);
  assert.equal(body.users[0].evidence_handles[0].finding_score_percent, 91);
  assert.deepEqual(body.received_category, ['model_distillation', 'nsfw_content_abuse']);

  const lastUrl = new URL(upstreamCalls.at(-1)?.url ?? '');
  assert.equal(lastUrl.pathname, '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/users/suspicious');
  assert.deepEqual(lastUrl.searchParams.getAll('category'), ['model_distillation', 'nsfw_content_abuse']);
  assert.equal(lastUrl.searchParams.get('range'), '30d');
  assert.equal(lastUrl.searchParams.get('minFindings'), '2');
  assert.equal(lastUrl.searchParams.get('limit'), '10');
  assert.equal(lastUrl.searchParams.get('candidateLimit'), '2000');
  assert.equal(lastUrl.searchParams.get('lookbackCandidateLimit'), '5000');
  assert.deepEqual(lastUrl.searchParams.getAll('meta'), ['stage=prod']);
  assert.equal(upstreamCalls.at(-1)?.authorization, 'Bearer user-access-token');
});

test('list_suspicious_users rejects empty category arrays', async () => {
  const { client } = await connectedClient();

  const result = await client.callTool({
    name: 'list_suspicious_users',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      categories: [],
    },
  });

  assert.equal(result.isError, true);
  assert.equal(
    upstreamCalls.some((call) => new URL(call.url).pathname.endsWith('/findings/users/suspicious')),
    false,
  );
});

test('group_findings can aggregate exact counts by triage verdict', async () => {
  const { client } = await connectedClient();
  const metadata = [{ key: 'stage', value: 'prod' }];
  const result = await client.callTool({
    name: 'group_findings',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      by: 'triage',
      range: '1d',
      owner: 'payments-agent',
      metadata,
    },
  });

  assert.equal(result.isError, undefined);
  const body = result.structuredContent as {
    by: string;
    exact_counts: boolean;
    triaged_count: number;
    items: Array<{ triage: string; count: number }>;
  };
  assert.equal(body.by, 'triage');
  assert.equal(body.exact_counts, true);
  assert.equal(body.triaged_count, 10);
  assert.deepEqual(
    body.items.map((item) => [item.triage, item.count]),
    [
      ['true_positive', 7],
      ['false_positive', 3],
      ['untriaged', 2],
    ],
  );

  const triageQueries = upstreamCalls
    .map((call) => new URL(call.url))
    .filter((url) => url.pathname === '/api/mcp/v1/firewalls/tenant-a-prod-us-west-2/findings/totals')
    .map((url) => ({
      triage: url.searchParams.get('triage'),
      owner: url.searchParams.get('apiKeyOwner'),
      ownerMode: url.searchParams.get('apiKeyOwnerMode'),
      meta: url.searchParams.getAll('meta'),
    }));
  assert.deepEqual(triageQueries, [
    { triage: 'true_positive', owner: 'payments-agent', ownerMode: 'trusted_alias', meta: ['stage=prod'] },
    { triage: 'false_positive', owner: 'payments-agent', ownerMode: 'trusted_alias', meta: ['stage=prod'] },
    { triage: 'untriaged', owner: 'payments-agent', ownerMode: 'trusted_alias', meta: ['stage=prod'] },
  ]);
});

test('group_findings rejects a mismatched constituent scope before aggregation', async () => {
  totalsScopeTenantByTriage.false_positive = 'another-pilot';
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'group_findings',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      by: 'triage',
      range: '1d',
    },
  });

  assert.equal(result.isError, true);
  assert.equal(
    (result.structuredContent as { error: { code: string } }).error.code,
    'upstream_scope_mismatch',
  );
});

test('group_findings rejects a mismatched deployment scope and allows matching deployment scopes', async () => {
  totalsScopeTenantByTriage.false_positive = 'another-tenant';
  totalsScopeKindByTriage.false_positive = 'deployment';
  const { client } = await connectedClient();

  const denied = await client.callTool({
    name: 'group_findings',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      by: 'triage',
      range: '1d',
    },
  });
  assert.equal(denied.isError, true);
  assert.deepEqual(denied.structuredContent, {
    error: {
      status: 502,
      code: 'upstream_scope_mismatch',
      message: 'firewall-ui response data scope did not match the authenticated tenant.',
    },
  });

  totalsScopeTenantByTriage.false_positive = 'acme';
  const allowed = await client.callTool({
    name: 'group_findings',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      by: 'triage',
      range: '1d',
    },
  });
  assert.equal(allowed.isError, undefined);
});

test('global admins still cannot aggregate inconsistent pilot scopes', async () => {
  principalAttestation = { ...(principalAttestation as object), is_admin: true };
  totalsScopeTenantByTriage = {
    true_positive: 'pilot-one', false_positive: 'pilot-two', untriaged: 'pilot-one',
  };
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'group_findings', arguments: { firewall_id: 'tenant-a-prod-us-west-2', by: 'triage' },
  });
  assert.equal(result.isError, true);
  assert.equal((result.structuredContent as { error: { code: string } }).error.code, 'upstream_scope_mismatch');
});

test('activity emits once per logical tool call with a minimal fail-open payload', async () => {
  process.env.MCP_ACTIVITY_ENABLED = 'true';
  process.env.MCP_ACTIVITY_INGEST_KEY = 'test-activity-key-with-at-least-32-characters';
  const { client } = await connectedClient();

  assert.equal(activityCalls.length, 0, 'initialization and tool discovery are excluded');
  const success = await client.callTool({
    name: 'group_findings',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      by: 'triage',
      range: '1d',
      owner: 'OWNER_CANARY_SECRET',
      metadata: [{ key: 'stage', value: 'CANARY_SECRET' }],
    },
  });
  assert.equal(success.isError, undefined);
  await Promise.all(deferredTasks);

  assert.equal(activityCalls.length, 1, 'three upstream totals reads emit one logical event');
  assert.equal(activityCalls[0].authorization, 'Bearer user-access-token');
  assert.equal(activityCalls[0].activityKey, process.env.MCP_ACTIVITY_INGEST_KEY);
  assert.deepEqual(JSON.parse(activityCalls[0].body ?? '{}'), {
    version: 1,
    tool_name: 'group_findings',
    outcome: 'success',
  });
  assert.doesNotMatch(activityCalls[0].body ?? '', /CANARY_SECRET|OWNER_CANARY_SECRET|tenant-a-prod|metadata|arguments/);

  deferredTasks = [];
  const failure = await client.callTool({
    name: 'get_firewall',
    arguments: { firewall_id: 'forbidden-prod-us-west-2' },
  });
  assert.equal(failure.isError, true);
  await Promise.all(deferredTasks);
  assert.deepEqual(JSON.parse(activityCalls[1].body ?? '{}'), {
    version: 1,
    tool_name: 'get_firewall',
    outcome: 'error',
  });

  deferredTasks = [];
  activitySinkFails = true;
  const failOpen = await client.callTool({ name: 'list_firewalls', arguments: {} });
  assert.equal(failOpen.isError, undefined);
  await Promise.all(deferredTasks);
});

test('activity excludes input validation failures', async () => {
  process.env.MCP_ACTIVITY_ENABLED = 'true';
  process.env.MCP_ACTIVITY_INGEST_KEY = 'test-activity-key-with-at-least-32-characters';
  const { client } = await connectedClient();

  const result = await client.callTool({
    name: 'list_suspicious_users',
    arguments: { firewall_id: 'tenant-a-prod-us-west-2', categories: [] },
  });
  assert.equal(result.isError, true);
  await Promise.all(deferredTasks);
  assert.equal(activityCalls.length, 0);
});

test('group_findings uses total fields when triage totals omit blocked', async () => {
  for (const envelope of ['nested-total', 'top-level-total'] as const) {
    resetRateLimitsForTests();
    totalsEnvelope = envelope;
    const { client } = await connectedClient();
    const result = await client.callTool({
      name: 'group_findings',
      arguments: {
        firewall_id: 'tenant-a-prod-us-west-2',
        by: 'triage',
        range: '1d',
      },
    });

    assert.equal(result.isError, undefined);
    const body = result.structuredContent as {
      exact_counts: boolean;
      triaged_count: number;
      items: Array<{ triage: string; count: number }>;
    };
    assert.equal(body.exact_counts, true);
    assert.equal(body.triaged_count, 10);
    assert.deepEqual(
      body.items.map((item) => [item.triage, item.count]),
      [
        ['true_positive', 7],
        ['false_positive', 3],
        ['untriaged', 2],
      ],
    );
  }
});

test('group_findings reports triaged_count for explicit triaged filter', async () => {
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'group_findings',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      by: 'triage',
      triage: 'triaged',
      range: '1d',
    },
  });

  assert.equal(result.isError, undefined);
  const body = result.structuredContent as {
    triaged_count: number;
    items: Array<{ triage: string; count: number }>;
  };
  assert.equal(body.triaged_count, 10);
  assert.deepEqual(body.items.map((item) => [item.triage, item.count]), [['triaged', 10]]);
});

test('normalizes firewall-ui errors into MCP tool errors', async () => {
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'get_firewall',
    arguments: { firewall_id: 'forbidden-prod-us-west-2' },
  });

  assert.equal(result.isError, true);
  const structured = result.structuredContent as { error: { status: number; code: string } };
  assert.equal(structured.error.status, 404);
  assert.equal(structured.error.code, 'firewall_not_found');
});

test('detail access audits metadata only and does not log payload text', async () => {
  const logLines: string[] = [];
  const originalConsole = {
    log: console.log,
    warn: console.warn,
    error: console.error,
  };
  console.log = (...args: unknown[]) => { logLines.push(args.join(' ')); };
  console.warn = (...args: unknown[]) => { logLines.push(args.join(' ')); };
  console.error = (...args: unknown[]) => { logLines.push(args.join(' ')); };
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';

  try {
    const { client } = await connectedClient();
    const result = await client.callTool({
      name: 'get_finding',
      arguments: {
        firewall_id: 'tenant-a-prod-us-west-2',
        finding_id: 'qa-find-001',
        reason: 'Investigating alert evidence citation.',
      },
    });

    assert.equal(result.isError, undefined);
    await waitFor(() => auditCalls.length === 1);
    assert.equal(auditCalls.length, 1);
    assert.match(auditCalls[0].body ?? '', /Investigating alert evidence citation/);
    assert.doesNotMatch(auditCalls[0].body ?? '', /CANARY_SECRET/);
    const audit = JSON.parse(auditCalls[0].body ?? '{}');
    assert.match(audit.event_id, /^[0-9a-f-]{36}$/);
    assert.equal(audit.actor_subject, 'auth0|user');
    assert.equal(audit.tenant, 'acme');
    assert.equal(audit.organization, 'org_acme');
    assert.equal(audit.oauth_client_id, 'dcr-test-client');
    assert.equal(audit.target_firewall_id, 'tenant-a-prod-us-west-2');
    assert.equal(audit.target_finding_id, 'qa-find-001');
    assert.equal(audit.outcome, 'success');
    assert.equal(audit.deployment_version, '321c91e-test');
    assert.equal(logLines.join('\n').includes('CANARY_SECRET'), false);
  } finally {
    console.log = originalConsole.log;
    console.warn = originalConsole.warn;
    console.error = originalConsole.error;
  }
});

test('mismatched finding scope is denied and audited as an error', async () => {
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  findingScopeKind = 'pilot_tenant';
  findingScopeTenant = 'another-pilot';
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'get_finding',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      finding_id: 'qa-find-001',
      reason: 'Verify tenant scope before recording successful access.',
    },
  });

  assert.equal(result.isError, true);
  assert.equal(
    (result.structuredContent as { error: { code: string } }).error.code,
    'upstream_scope_mismatch',
  );
  assert.equal(auditCalls.length, 1);
  assert.equal(JSON.parse(auditCalls[0].body ?? '{}').outcome, 'error');
});

test('sensitive reads reject a mismatched deployment scope and allow the matching tenant', async () => {
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  findingScopeKind = 'deployment';
  findingScopeTenant = 'another-tenant';
  const { client } = await connectedClient();
  const arguments_ = {
    firewall_id: 'tenant-a-prod-us-west-2',
    finding_id: 'qa-find-001',
    reason: 'Verify deployment tenant scope before returning sensitive evidence.',
  };

  const denied = await client.callTool({ name: 'get_finding', arguments: arguments_ });
  assert.equal(denied.isError, true);
  assert.deepEqual(denied.structuredContent, {
    error: {
      status: 502,
      code: 'upstream_scope_mismatch',
      message: 'firewall-ui response data scope did not match the authenticated tenant.',
    },
  });
  assert.equal(auditCalls.length, 1);
  assert.equal(JSON.parse(auditCalls[0].body ?? '{}').outcome, 'error');

  findingScopeTenant = 'acme';
  const allowed = await client.callTool({ name: 'get_finding', arguments: arguments_ });
  assert.equal(allowed.isError, undefined);
  assert.equal(auditCalls.length, 2);
  assert.equal(JSON.parse(auditCalls[1].body ?? '{}').outcome, 'success');
});

test('mismatched conversation scope is denied and audited as an error', async () => {
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  conversationScopeKind = 'pilot_tenant';
  conversationScopeTenant = 'another-pilot';
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'get_conversation',
    arguments: {
      handle: 'opaque-conversation-handle',
      reason: 'Verify tenant scope before recording successful access.',
    },
  });

  assert.equal(result.isError, true);
  assert.equal(
    (result.structuredContent as { error: { code: string } }).error.code,
    'upstream_scope_mismatch',
  );
  assert.equal(auditCalls.length, 1);
  assert.equal(JSON.parse(auditCalls[0].body ?? '{}').outcome, 'error');
});

test('default sensitive reads audit the canonical resolved firewall', async () => {
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'get_finding',
    arguments: {
      finding_id: 'qa-find-001',
      reason: 'Investigating default-selected tenant evidence.',
    },
  });

  assert.equal(result.isError, undefined);
  assert.equal(auditCalls.length, 1);
  const audit = JSON.parse(auditCalls[0].body ?? '{}');
  assert.equal(audit.target_firewall_id, 'tenant-b-cascade-alpha');
  assert.equal(audit.target_finding_id, 'qa-find-001');
  assert.equal(audit.outcome, 'success');
  assert.deepEqual(
    upstreamCalls
      .map((call) => new URL(call.url).pathname)
      .filter((path) => path.startsWith('/api/mcp/v1/firewalls/')),
    [
      '/api/mcp/v1/firewalls/default',
      '/api/mcp/v1/firewalls/tenant-b-cascade-alpha/findings/qa-find-001',
    ],
  );
});

test('failed detail reads produce an attributed error audit event', async () => {
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'get_finding',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      finding_id: 'missing-finding',
      reason: 'Investigating a stale finding handle.',
    },
  });

  assert.equal(result.isError, true);
  assert.equal(auditCalls.length, 1);
  const audit = JSON.parse(auditCalls[0].body ?? '{}');
  assert.equal(audit.outcome, 'error');
  assert.equal(audit.actor_subject, 'auth0|user');
  assert.equal(audit.tenant, 'acme');
  assert.equal(audit.organization, 'org_acme');
  assert.equal(audit.oauth_client_id, 'dcr-test-client');
  assert.equal(audit.target_finding_id, 'missing-finding');
  assert.equal(audit.deployment_version, '321c91e-test');
});

test('failed default sensitive reads audit the canonical resolved firewall', async () => {
  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  const { client } = await connectedClient();
  const result = await client.callTool({
    name: 'get_finding',
    arguments: {
      finding_id: 'missing-finding',
      reason: 'Investigating missing default-selected evidence.',
    },
  });

  assert.equal(result.isError, true);
  assert.equal(auditCalls.length, 1);
  const audit = JSON.parse(auditCalls[0].body ?? '{}');
  assert.equal(audit.target_firewall_id, 'tenant-b-cascade-alpha');
  assert.equal(audit.target_finding_id, 'missing-finding');
  assert.equal(audit.outcome, 'error');
  assert.deepEqual(
    upstreamCalls
      .map((call) => new URL(call.url).pathname)
      .filter((path) => path.startsWith('/api/mcp/v1/firewalls/')),
    [
      '/api/mcp/v1/firewalls/default',
      '/api/mcp/v1/firewalls/tenant-b-cascade-alpha/findings/missing-finding',
    ],
  );
});

test('sensitive evidence is withheld when durable audit is absent or rejects the event', async () => {
  const absent = await connectedClient();
  const absentResult = await absent.client.callTool({
    name: 'get_finding',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      finding_id: 'qa-find-001',
      reason: 'Verify audit fail closed behavior.',
    },
  });
  assert.equal(absentResult.isError, true);
  assert.equal(
    (absentResult.structuredContent as { error: { code: string } }).error.code,
    'sensitive_audit_unavailable',
  );
  assert.equal(
    upstreamCalls.some((call) =>
      new URL(call.url).pathname.endsWith('/findings/qa-find-001')),
    false,
  );

  process.env.MCP_AUDIT_URL = 'https://audit.test/events';
  auditSinkFails = true;
  const rejected = await connectedClient();
  const rejectedResult = await rejected.client.callTool({
    name: 'get_finding',
    arguments: {
      firewall_id: 'tenant-a-prod-us-west-2',
      finding_id: 'qa-find-001',
      reason: 'Verify rejected audit behavior.',
    },
  });
  assert.equal(rejectedResult.isError, true);
  assert.equal(
    (rejectedResult.structuredContent as { error: { code: string } }).error.code,
    'sensitive_audit_unavailable',
  );
});

test('response cap is clamped to the hard ceiling', () => {
  process.env.MCP_MAX_RESPONSE_BYTES = '999999999999';
  assert.equal(readConfig().maxResponseBytes, 5_000_000);
});

test('chunked upstream responses are rejected as soon as they exceed the size cap', async () => {
  globalThis.fetch = (async () =>
    new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"value":"'));
        controller.enqueue(new TextEncoder().encode('x'.repeat(32)));
        controller.enqueue(new TextEncoder().encode('"}'));
        controller.close();
      },
    }), {
      headers: { 'content-type': 'application/json' },
    })) as typeof fetch;

  await assert.rejects(
    () => firewallGetJson({
      path: '/api/mcp/v1/firewalls',
      token: 'user-access-token',
      config: {
        ...readConfig(),
        maxResponseBytes: 16,
      },
    }),
    (err) =>
      err instanceof FirewallApiError &&
      err.status === 413 &&
      err.code === 'upstream_response_too_large',
  );
});


test('adaptive topic catalogs preserve all pages, snapshot and scoped discovery diagnostics', async () => {
  process.env.MCP_RATE_LIMIT_BURST = '100';
  process.env.MCP_RATE_LIMIT_REQUESTS_PER_SECOND = '100';
  const { client } = await connectedClient();
  const baseFetch = globalThis.fetch;
  const upstreamPages: string[] = [];
  const diagnostics = {
    status: 'quality_rejected', run_id: 'run-v5', publication_status: 'rejected',
    reason: 'assignment_coverage_below_075', eligible_conversations: 618,
    assigned_conversations: 162, last_successful_publication_at: '2026-09-09T06:02:38Z',
  };
  const regions = [
    { region: 'us-west-2', state: 'stale', discovery: diagnostics },
    { region: 'us-east-1', state: 'empty', discovery: { status: 'completed' } },
  ];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const req = requestFrom(input, init);
    const url = new URL(req.url);
    const response = await baseFetch(input, init);
    if (url.hostname !== 'firewall.test' || !url.pathname.endsWith('/conversation-topics')) return response;
    const base = await response.json();
    const offset = Number(url.searchParams.get('cursor') ?? '0');
    upstreamPages.push(url.searchParams.get('cursor') ?? '');
    return Response.json({ ...base, state: 'stale', as_of: '2026-09-09T06:02:38Z',
      discovery: diagnostics,
      regions,
      topics: Array.from({ length: 50 }, (_, index) => ({ topic_id: `topic-${offset + index}` })),
      next_cursor: offset + 50 < 200 ? String(offset + 50) : null,
      warnings: ['The last-good catalog is stale; the latest candidate was quality rejected.'],
    });
  }) as typeof fetch;
  const ids: string[] = [];
  let cursor: string | undefined;
  do {
    const result = await client.callTool({ name: 'list_conversation_topics', arguments: {
      page_size: 50, status: 'all', ...(cursor ? { cursor } : {}),
    } });
    assert.equal(result.isError, undefined, JSON.stringify(result));
    const body = result.structuredContent as { topics: Array<{ topic_id: string }>;
      next_cursor: string | null; state: string; as_of: string; discovery: typeof diagnostics;
      regions: typeof regions; warnings: string[] };
    assert.equal(body.state, 'stale');
    assert.equal(body.as_of, '2026-09-09T06:02:38Z');
    assert.deepEqual(body.discovery, diagnostics);
    assert.deepEqual(body.regions, regions);
    assert.match(body.warnings[0], /quality rejected/);
    ids.push(...body.topics.map((topic) => topic.topic_id));
    cursor = body.next_cursor ?? undefined;
  } while (cursor);
  assert.deepEqual(upstreamPages, ['', '50', '100', '150']);
  assert.equal(ids.length, 200);
  assert.equal(new Set(ids).size, 200);
  assert.equal(ids.at(-1), 'topic-199');
});

test('topic detail forwards empty, building, partial and unavailable readiness without inventing success', async () => {
  process.env.MCP_RATE_LIMIT_BURST = '100';
  process.env.MCP_RATE_LIMIT_REQUESTS_PER_SECOND = '100';
  const { client } = await connectedClient();
  const baseFetch = globalThis.fetch;
  let state = 'empty';
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const req = requestFrom(input, init);
    const response = await baseFetch(input, init);
    const url = new URL(req.url);
    if (url.hostname !== 'firewall.test' || !url.pathname.endsWith('/conversation-topics/topic-1')) return response;
    return Response.json({ ...await response.json(), state, topic: null,
      discovery: { status: state === 'building' ? 'running' : 'completed' },
      warnings: [`Explicit readiness: ${state}`] });
  }) as typeof fetch;
  for (state of ['empty', 'building', 'partial', 'unavailable']) {
    const result = await client.callTool({ name: 'get_conversation_topic', arguments: { topic_id: 'topic-1' } });
    const body = result.structuredContent as { state: string; topic: unknown; warnings: string[];
      discovery: { status: string } };
    assert.equal(result.isError, undefined);
    assert.equal(body.state, state);
    assert.deepEqual(body.discovery, { status: state === 'building' ? 'running' : 'completed' });
    assert.equal(body.topic, null);
    assert.deepEqual(body.warnings, [`Explicit readiness: ${state}`]);
  }
});


test('packaged customer catalog dashboard responses survive the authenticated MCP proxy', {
  skip: !process.env.SILMARIL_TOPIC_CATALOG_DASHBOARD_REPORT,
}, async () => {
  const { readFile, writeFile } = await import('node:fs/promises');
  const raw = await readFile(process.env.SILMARIL_TOPIC_CATALOG_DASHBOARD_REPORT!, 'utf8');
  const report = JSON.parse(raw) as {
    schema: string; status: string; artifact_sha256: string; firewall_ui_commit: string;
    firewall_id: string; pages: Array<Record<string, unknown>>; detail: Array<Record<string, unknown>>;
  };
  assert.equal(report.schema, 'silmaril-topic-catalog-dashboard-contract-v2');
  assert.equal(report.status, 'passed');
  assert.match(report.artifact_sha256, /^[a-f0-9]{64}$/);
  assert.ok(report.pages.length >= 3);
  process.env.MCP_RATE_LIMIT_BURST = '100';
  process.env.MCP_RATE_LIMIT_REQUESTS_PER_SECOND = '100';
  const { client } = await connectedClient();
  const baseFetch = globalThis.fetch;
  const basePath = `/api/mcp/v1/firewalls/${encodeURIComponent(report.firewall_id)}/conversation-topics`;
  const cursorPages = new Map<string, Record<string, unknown>>();
  report.pages.forEach((page, index) => cursorPages.set(
    index === 0 ? '' : String(report.pages[index - 1].next_cursor), page,
  ));
  const detail = report.detail[0];
  assert.ok(detail?.topic);
  const topicId = (detail.topic as { topic_id: string }).topic_id;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const req = requestFrom(input, init);
    const url = new URL(req.url);
    if (url.hostname === 'firewall.test' && url.pathname === basePath) {
      assert.match(req.headers.get('authorization') ?? '', /^Bearer /);
      const page = cursorPages.get(url.searchParams.get('cursor') ?? '');
      assert.ok(page, 'The proxy must forward the exact dashboard continuation');
      return Response.json(page);
    }
    if (url.hostname === 'firewall.test' && url.pathname === `${basePath}/${encodeURIComponent(topicId)}`) {
      assert.match(req.headers.get('authorization') ?? '', /^Bearer /);
      return Response.json(detail);
    }
    return baseFetch(input, init);
  }) as typeof fetch;
  const ids: string[] = [];
  let cursor: string | undefined;
  let pageIndex = 0;
  do {
    const result = await client.callTool({ name: 'list_conversation_topics', arguments: {
      firewall_id: report.firewall_id, page_size: 50, ...(cursor ? { cursor } : {}),
    } });
    assert.equal(result.isError, undefined, JSON.stringify(result));
    assert.deepEqual(result.structuredContent, report.pages[pageIndex]);
    const page = result.structuredContent as { topics: Array<{ topic_id: string }>; next_cursor: string | null };
    ids.push(...page.topics.map((topic) => topic.topic_id));
    cursor = page.next_cursor ?? undefined;
    pageIndex += 1;
  } while (cursor);
  assert.equal(pageIndex, report.pages.length);
  assert.equal(new Set(ids).size, ids.length);
  const detailResult = await client.callTool({ name: 'get_conversation_topic', arguments: {
    firewall_id: report.firewall_id, topic_id: topicId,
  } });
  assert.equal(detailResult.isError, undefined, JSON.stringify(detailResult));
  assert.deepEqual(detailResult.structuredContent, detail);
  const outputPath = process.env.SILMARIL_TOPIC_CATALOG_MCP_REPORT;
  if (outputPath) await writeFile(outputPath, JSON.stringify({
    schema: 'silmaril-topic-catalog-proxy-contract-v2', status: 'passed',
    artifact_sha256: report.artifact_sha256, firewall_ui_commit: report.firewall_ui_commit,
    mcp_commit: process.env.SILMARIL_TOPIC_CATALOG_MCP_COMMIT,
    dashboard_report_sha256: createHash('sha256').update(raw).digest('hex'),
    topics: ids.length, pages: pageIndex,
    checks: { authenticated_proxy: true, complete_traversal: true, exact_response_preservation: true, detail: true },
  }, null, 2));
});
