import assert from 'node:assert/strict';
import test from 'node:test';
import { auditDetailAccess } from '../src/audit';
import { readConfig } from '../src/config';
import { GET as ready } from '../app/readyz/route';
import {
  getFirewallMcpPublicConfig,
  resetFirewallMcpPublicConfigCacheForTests,
} from '../src/firewall-ui-config';
import { GET as live } from '../app/healthz/route';

const event = {
  tool: 'get_conversation' as const, firewallId: 'customer-installation',
  target: { type: 'conversation' as const, id: 'opaque-handle' }, reason: 'Investigate incident',
  requestId: 'request-1', outcome: 'success' as const,
  actor: { subject: 'user', actorEmail: null, tenant: 'customer', organization: 'org_customer', isAdmin: false, clientId: 'client', tokenId: null },
};

const readyRequest = (signal?: AbortSignal) => new Request('https://dashboard.example.test/readyz', { signal });

test('audit user credentials only reach the configured evidence authority', async (t) => {
  process.env.FIREWALL_UI_BASE_URL = 'https://dashboard.example.test';
  const config = readConfig();
  const seen: string[] = [];
  t.mock.method(globalThis, 'fetch', async (_url: unknown, init?: RequestInit) => {
    seen.push(new Headers(init?.headers).get('authorization') ?? '');
    assert.equal(String(init?.body).includes('user-access-token'), false);
    return Response.json({ status: 'persisted' }, { status: 201 });
  });
  await auditDetailAccess(event, { ...config, auditUrl: 'https://dashboard.example.test/api/mcp/v1/audit' }, undefined, 'user-access-token');
  await auditDetailAccess(event, { ...config, auditUrl: 'https://external-audit.example.test/events' }, undefined, 'user-access-token');
  assert.deepEqual(seen, ['Bearer user-access-token', '']);
});

test('liveness does not depend on external identity or evidence services', async () => {
  assert.equal((await live()).status, 200);
});


test('readiness rejects absent OAuth clients and accepts the OAuth byte-length contract', async (t) => {
  const original = { ...process.env };
  t.after(() => { process.env = original; resetFirewallMcpPublicConfigCacheForTests(); });
  process.env.FIREWALL_UI_BASE_URL = 'https://dashboard.example.test';
  process.env.MCP_PUBLIC_BASE_URL = 'https://dashboard.example.test';
  process.env.MCP_AUDIT_URL = 'https://dashboard.example.test/api/mcp/v1/audit';
  process.env.MCP_OAUTH_STATE_SECRET = 'é'.repeat(16);
  let client: string | null = null;
  t.mock.method(globalThis, 'fetch', async () => Response.json({ version: 'v1', enabled: true,
    issuer: 'https://auth.example.test/', authorization_servers: ['https://auth.example.test/'],
    audience: 'https://dashboard.example.test/mcp', scopes: ['firewalls:read'],
    oauth: { client_id: client, client_id_source: 'installation' } }));
  resetFirewallMcpPublicConfigCacheForTests();
  assert.equal((await ready(readyRequest())).status, 503);
  client = 'public-installation-client';
  assert.equal((await ready(readyRequest())).status, 200);
  process.env.MCP_OAUTH_STATE_SECRET = 'short';
  assert.equal((await ready(readyRequest())).status, 503);
});

test('readiness checks the upstream without reading or updating the shared config cache', async (t) => {
  const original = { ...process.env };
  t.after(() => { process.env = original; resetFirewallMcpPublicConfigCacheForTests(); });
  process.env.FIREWALL_UI_BASE_URL = 'https://readiness.example.test';
  process.env.MCP_PUBLIC_BASE_URL = 'https://readiness.example.test';
  process.env.MCP_AUDIT_URL = 'https://readiness.example.test/api/mcp/v1/audit';
  process.env.MCP_OAUTH_STATE_SECRET = 'x'.repeat(32);
  process.env.MCP_PUBLIC_CONFIG_CACHE_MS = '300000';

  let upstreamStatus = 200;
  let clientId = 'cached-client';
  const fetchMock = t.mock.method(globalThis, 'fetch', async () => {
    if (upstreamStatus !== 200) return new Response(null, { status: upstreamStatus });
    return Response.json({
      version: 'v1', enabled: true,
      issuer: 'https://auth.example.test/', authorization_servers: ['https://auth.example.test/'],
      audience: 'https://readiness.example.test/mcp', scopes: ['firewalls:read'],
      oauth: { client_id: clientId, client_id_source: 'installation' },
    });
  });

  const config = readConfig();
  const cached = await getFirewallMcpPublicConfig(config);
  assert.equal(cached.oauth?.client_id, 'cached-client');
  assert.equal(fetchMock.mock.callCount(), 1);

  upstreamStatus = 503;
  const unavailable = await ready(readyRequest());
  assert.equal(unavailable.status, 503);
  assert.deepEqual(await unavailable.json(), { status: 'unavailable' });
  assert.equal(fetchMock.mock.callCount(), 2);
  assert.strictEqual(await getFirewallMcpPublicConfig(config), cached);
  assert.equal(fetchMock.mock.callCount(), 2);

  upstreamStatus = 200;
  clientId = 'fresh-client';
  assert.equal((await ready(readyRequest())).status, 200);
  assert.equal(fetchMock.mock.callCount(), 3);
  assert.strictEqual(await getFirewallMcpPublicConfig(config), cached);
  assert.equal(fetchMock.mock.callCount(), 3);
});

test('readiness cancels its pending upstream fetch when the probe disconnects', async (t) => {
  const original = { ...process.env };
  t.after(() => { process.env = original; resetFirewallMcpPublicConfigCacheForTests(); });
  process.env.FIREWALL_UI_BASE_URL = 'https://readiness.example.test';
  process.env.MCP_PUBLIC_BASE_URL = 'https://readiness.example.test';
  process.env.MCP_AUDIT_URL = 'https://readiness.example.test/api/mcp/v1/audit';
  process.env.MCP_OAUTH_STATE_SECRET = 'x'.repeat(32);
  process.env.MCP_UPSTREAM_TIMEOUT_MS = '20000';
  resetFirewallMcpPublicConfigCacheForTests();

  let upstreamSignal: AbortSignal | undefined;
  let started!: () => void;
  const fetchStarted = new Promise<void>((resolve) => { started = resolve; });
  t.mock.method(globalThis, 'fetch', (_url: unknown, init?: RequestInit) => {
    upstreamSignal = init?.signal ?? undefined;
    started();
    return new Promise<Response>((_resolve, reject) => {
      upstreamSignal?.addEventListener('abort', () => reject(upstreamSignal?.reason), { once: true });
    });
  });

  const controller = new AbortController();
  const pending = ready(readyRequest(controller.signal));
  await fetchStarted;
  assert.equal(upstreamSignal?.aborted, false);
  controller.abort();
  assert.equal(upstreamSignal?.aborted, true);
  const response = await pending;
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { status: 'unavailable' });
});
