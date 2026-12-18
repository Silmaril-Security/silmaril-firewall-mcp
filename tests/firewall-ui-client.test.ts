import assert from 'node:assert/strict';
import test from 'node:test';
import { readConfig } from '../src/config';
import { FirewallApiError, firewallGetJson, firewallGetNoContent, firewallPostJson } from '../src/firewall-ui-client';

test('declared oversized responses cancel the upstream body', async (t) => {
  const config = readConfigForLocalTest();
  let cancelled = false;
  t.mock.method(globalThis, 'fetch', async () => new Response(
    new ReadableStream({
      cancel() {
        cancelled = true;
        throw new Error('connection already closed');
      },
    }),
    { headers: { 'content-length': '32' } },
  ));

  await assert.rejects(
    firewallGetJson({ path: '/firewalls', token: 'test-token', config }),
    (err) => err instanceof FirewallApiError
      && err.status === 413
      && err.code === 'upstream_response_too_large',
  );
  assert.equal(cancelled, true);
});

test('streamed oversized responses keep the size error when cancellation fails', async (t) => {
  const config = readConfigForLocalTest();
  let cancelled = false;
  t.mock.method(globalThis, 'fetch', async () => new Response(
    new ReadableStream({
      pull(controller) {
        controller.enqueue(new Uint8Array(12));
      },
      cancel() {
        cancelled = true;
        throw new Error('connection already closed');
      },
    }),
  ));

  await assert.rejects(
    firewallGetJson({ path: '/firewalls', token: 'test-token', config }),
    (err) => err instanceof FirewallApiError
      && err.status === 413
      && err.code === 'upstream_response_too_large',
  );
  assert.equal(cancelled, true);
});

for (const [method, request] of [
  ['GET', firewallGetJson],
  ['POST', firewallPostJson],
] as const) {
  test(`${method} rejects missing JSON on successful upstream responses`, async (t) => {
    const config = readConfigForLocalTest();
    t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 204 }));
    await assert.rejects(
      request({ path: '/firewalls', token: 'test-token', config, body: {} }),
      (error) => error instanceof FirewallApiError
        && error.status === 204
        && error.code === 'upstream_invalid_json',
    );
  });

  test(`${method} preserves upstream status when an unsuccessful response has no body`, async (t) => {
    const config = readConfigForLocalTest();
    t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 503 }));
    await assert.rejects(
      request({ path: '/firewalls', token: 'test-token', config, body: {} }),
      (error) => error instanceof FirewallApiError
        && error.status === 503
        && error.code === 'upstream_error',
    );
  });
}

test('upstream deadline returns a typed 504 while a caller abort keeps its reason', async (t) => {
  const config = readConfigForLocalTest();
  const caller = new AbortController();
  const reason = new Error('cancelled by caller');
  const keepAlive = setTimeout(() => {}, 1000);
  t.after(() => clearTimeout(keepAlive));
  t.mock.method(globalThis, 'fetch', (_url: URL, options: RequestInit) => {
    const signal = options.signal!;
    return new Promise<Response>((_, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason), { once: true });
    });
  });
  const request = { path: '/firewalls', token: 'test-token', config };
  await assert.rejects(
    firewallGetJson({ ...request, timeoutMs: 5 }),
    (error) => error instanceof FirewallApiError
      && error.status === 504 && error.code === 'upstream_timeout',
  );
  const pending = firewallPostJson({ ...request, body: {}, signal: caller.signal });
  caller.abort(reason);
  await assert.rejects(pending, (error) => error === reason);
});

test('the upstream deadline also covers streaming the response body', async (t) => {
  const keepAlive = setTimeout(() => {}, 1000);
  t.after(() => clearTimeout(keepAlive));
  t.mock.method(globalThis, 'fetch', async (_url: URL, options: RequestInit) => new Response(
    new ReadableStream({
      start(controller) {
        options.signal!.addEventListener('abort', () => {
          controller.error(new DOMException('body aborted', 'AbortError'));
        }, { once: true });
      },
    }),
  ));
  await assert.rejects(
    firewallGetJson({
      path: '/firewalls', token: 'test-token', config: readConfigForLocalTest(), timeoutMs: 5,
    }),
    (error) => error instanceof FirewallApiError
      && error.status === 504 && error.code === 'upstream_timeout',
  );
});

test('status-only GET accepts a 204 response', async (t) => {
  const config = readConfigForLocalTest();
  t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 204 }));
  await firewallGetNoContent({ path: '/api/mcp/v1/admin/access', token: 'test-token', config });
});

test('numeric configuration uses the defaults when flooring leaves zero', (t) => {
  const previous = process.env;
  process.env = { ...previous, FIREWALL_UI_BASE_URL: 'https://dashboard.example.test' };
  t.after(() => { process.env = previous; });
  delete process.env.MCP_MAX_RESPONSE_BYTES;
  delete process.env.MCP_UPSTREAM_TIMEOUT_MS;
  const defaults = readConfig();
  process.env.MCP_MAX_RESPONSE_BYTES = '0.5';
  process.env.MCP_UPSTREAM_TIMEOUT_MS = '0.9';
  assert.equal(readConfig().maxResponseBytes, defaults.maxResponseBytes);
  assert.equal(readConfig().upstreamTimeoutMs, defaults.upstreamTimeoutMs);
  process.env.MCP_UPSTREAM_TIMEOUT_MS = '12.9';
  assert.equal(readConfig().upstreamTimeoutMs, 12);
});

function readConfigForLocalTest() {
  const previous = process.env.FIREWALL_UI_BASE_URL;
  process.env.FIREWALL_UI_BASE_URL = 'https://dashboard.example.test';
  try {
    return { ...readConfig(), maxResponseBytes: 16 };
  } finally {
    if (previous === undefined) delete process.env.FIREWALL_UI_BASE_URL;
    else process.env.FIREWALL_UI_BASE_URL = previous;
  }
}
