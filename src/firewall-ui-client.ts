import type { ServerConfig } from './config';

export class FirewallApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export interface FirewallRequestOptions {
  path: string;
  token: string;
  config: ServerConfig;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface FirewallPostRequestOptions extends FirewallRequestOptions {
  body: unknown;
}

function joinPath(baseUrl: string, path: string): URL {
  const base = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;
  return new URL(path.replace(/^\//, ''), base);
}

const responseTooLarge = (): FirewallApiError =>
  new FirewallApiError(413, 'upstream_response_too_large', 'firewall-ui response exceeded the MCP response size cap.');

async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  const contentLength = response.headers.get('content-length');
  if (contentLength && Number(contentLength) > maxBytes) {
    void response.body?.cancel().catch(() => undefined);
    throw responseTooLarge();
  }

  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const chunks: string[] = [];
  let bytesRead = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytesRead += value.byteLength;
      if (bytesRead > maxBytes) {
        void reader.cancel().catch(() => undefined);
        throw responseTooLarge();
      }
      chunks.push(decoder.decode(value, { stream: true }));
    }
  } finally {
    reader.releaseLock();
  }

  chunks.push(decoder.decode());
  return chunks.join('');
}

async function firewallRequest<T>(
  { path, token, config, signal, timeoutMs }: FirewallRequestOptions,
  request: { method: 'GET' } | { method: 'POST'; body: unknown },
  read: (response: Response) => Promise<T>,
): Promise<T> {
  const deadline = AbortSignal.timeout(timeoutMs ?? config.upstreamTimeoutMs);
  const upstreamSignal = signal ? AbortSignal.any([signal, deadline]) : deadline;
  try {
    const response = await fetch(joinPath(config.firewallUiBaseUrl, path), {
      method: request.method,
      headers: {
        accept: 'application/json',
        authorization: `Bearer ${token}`,
        ...(request.method === 'POST' ? { 'content-type': 'application/json' } : {}),
      },
      body: request.method === 'POST' ? JSON.stringify(request.body) : undefined,
      cache: 'no-store',
      redirect: 'error',
      signal: upstreamSignal,
    });
    return await read(response);
  } catch (error) {
    // Fetch body readers can report AbortError even when the deadline supplied TimeoutError.
    if (deadline.aborted && upstreamSignal.reason === deadline.reason
      && (error === deadline.reason || (error instanceof DOMException && error.name === 'AbortError'))) {
      throw new FirewallApiError(504, 'upstream_timeout', 'firewall-ui did not respond within the MCP timeout.');
    }
    throw error;
  }
}

export function firewallGetJson<T>(options: FirewallRequestOptions): Promise<T> {
  return firewallRequest(options, { method: 'GET' }, (response) =>
    readJsonResponse<T>(response, options.config.maxResponseBytes));
}

export function firewallGetNoContent(options: FirewallRequestOptions): Promise<void> {
  return firewallRequest(options, { method: 'GET' }, async (response) => {
    if (response.status !== 204) {
      await readJsonResponse(response, options.config.maxResponseBytes);
    }
  });
}

export function firewallPostJson<T>(options: FirewallPostRequestOptions): Promise<T> {
  return firewallRequest(options, { method: 'POST', body: options.body }, (response) =>
    readJsonResponse<T>(response, options.config.maxResponseBytes));
}

async function readJsonResponse<T>(response: Response, maxResponseBytes: number): Promise<T> {
  const text = await readBoundedText(response, maxResponseBytes);
  let parsed: unknown = null;
  if (response.ok || text.length > 0) {
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new FirewallApiError(response.status, 'upstream_invalid_json', 'firewall-ui returned invalid JSON.');
    }
  }

  if (!response.ok) {
    const error = parsed && typeof parsed === 'object' && 'error' in parsed
      ? (parsed as { error?: { code?: unknown; message?: unknown } }).error
      : null;
    throw new FirewallApiError(
      response.status,
      typeof error?.code === 'string' ? error.code : 'upstream_error',
      typeof error?.message === 'string' ? error.message : 'firewall-ui request failed.',
    );
  }

  return parsed as T;
}

type QueryPrimitive = string | number | boolean;
type QueryValue = QueryPrimitive | null | undefined;

export type QueryParams = Record<string, QueryValue | readonly QueryValue[]>;

export function pathWithQuery(path: string, params: QueryParams): string {
  const search = new URLSearchParams();
  const append = (key: string, value: QueryValue) => {
    if (value !== undefined && value !== null && value !== '') {
      search.append(key, String(value));
    }
  };

  for (const [key, value] of Object.entries(params)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        append(key, item);
      }
    } else {
      append(key, value as QueryValue);
    }
  }

  const query = search.toString();
  return query ? `${path}?${query}` : path;
}

export function enc(value: string): string {
  return encodeURIComponent(value);
}
