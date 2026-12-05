import { createHash, randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';

export const CLAUDE_CODE_CLIENT_ID = 'https://claude.ai/oauth/claude-code-client-metadata';
const CIMD_REDIRECT_URI = 'http://localhost:43123/callback';
const DCR_REDIRECT_URI = 'http://127.0.0.1:43124/callback';

interface ProbeClient {
  name: string;
  clientId: string;
  redirectUri: string;
}

export interface OAuthInteropResult {
  checked: number;
  failures: string[];
}

export interface OAuthInteropOptions {
  fetch?: typeof globalThis.fetch;
  cimdClientIds?: readonly string[];
}

function challengeParameter(header: string | null, name: string): string | undefined {
  return new RegExp(`${name}="([^"]*)"`).exec(header ?? '')?.[1];
}

function authorizationServerMetadataUrl(issuer: string): URL {
  const url = new URL(issuer);
  return new URL(`/.well-known/oauth-authorization-server${url.pathname.replace(/\/$/, '')}`, url);
}

async function fetchJson(
  fetchImpl: typeof globalThis.fetch,
  url: string | URL,
  init?: RequestInit,
): Promise<Record<string, unknown>> {
  const response = await fetchImpl(url, init);
  if (!response.ok) throw new Error(`${url} returned HTTP ${response.status}: ${await response.text()}`);
  return response.json() as Promise<Record<string, unknown>>;
}

async function authorizationRefusal(
  fetchImpl: typeof globalThis.fetch,
  authorizationEndpoint: string,
  resource: string,
  client: ProbeClient,
  scope: string | null,
): Promise<string | null> {
  const url = new URL(authorizationEndpoint);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: client.clientId,
    redirect_uri: client.redirectUri,
    state: randomBytes(16).toString('base64url'),
    code_challenge: createHash('sha256').update(randomBytes(32).toString('base64url')).digest('base64url'),
    code_challenge_method: 'S256',
    resource,
    ...(scope === null ? {} : { scope }),
  }).toString();
  const response = await fetchImpl(url, { redirect: 'manual' });
  const location = response.headers.get('location');
  if (response.status !== 302 || !location) {
    return `HTTP ${response.status} ${await response.text()}`;
  }
  const redirect = new URL(location);
  if (redirect.origin === new URL(client.redirectUri).origin || redirect.searchParams.has('error')) {
    return `${redirect.searchParams.get('error')}: ${redirect.searchParams.get('error_description')}`;
  }
  return null;
}

export async function probeOAuthInterop(
  mcpUrl: string,
  {
    fetch: fetchImpl = globalThis.fetch,
    cimdClientIds = [CLAUDE_CODE_CLIENT_ID],
  }: OAuthInteropOptions = {},
): Promise<OAuthInteropResult> {
  const challenge = await fetchImpl(mcpUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  const header = challenge.headers.get('www-authenticate');
  const resourceMetadataUrl = challengeParameter(header, 'resource_metadata');
  if (challenge.status !== 401 || !resourceMetadataUrl) {
    throw new Error(`${mcpUrl} did not issue an OAuth challenge (HTTP ${challenge.status}).`);
  }
  const resourceMetadata = await fetchJson(fetchImpl, resourceMetadataUrl);
  const resource = resourceMetadata.resource as string;
  const resourceScopes = resourceMetadata.scopes_supported as string[];
  const [issuer] = resourceMetadata.authorization_servers as string[];
  const serverMetadata = await fetchJson(fetchImpl, authorizationServerMetadataUrl(issuer));
  const authorizationEndpoint = serverMetadata.authorization_endpoint as string;

  const registration = await fetchJson(fetchImpl, serverMetadata.registration_endpoint as string, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Silmaril OAuth interop probe',
      redirect_uris: [DCR_REDIRECT_URI],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    }),
  });
  const cimdSupported = serverMetadata.client_id_metadata_document_supported === true;
  const clients: ProbeClient[] = [
    ...(cimdSupported
      ? cimdClientIds.map((clientId) => ({ name: clientId, clientId, redirectUri: CIMD_REDIRECT_URI }))
      : []),
    { name: 'DCR without scope', clientId: registration.client_id as string, redirectUri: DCR_REDIRECT_URI },
  ];
  const scopeSets = new Map<string, string | null>([
    ['scope omitted', null],
    ['401 challenge', challengeParameter(header, 'scope') ?? null],
    ['protected resource scopes_supported', resourceScopes.join(' ')],
    ['authorization server scopes_supported', (serverMetadata.scopes_supported as string[]).join(' ')],
    ...resourceScopes.map((scope): [string, string] => [`single scope ${scope}`, scope]),
  ]);

  const failures = cimdSupported
    ? []
    : cimdClientIds.map((clientId) =>
      `${clientId}: authorization server does not advertise client_id_metadata_document_supported`);
  for (const client of clients) {
    for (const [source, scope] of scopeSets) {
      const refusal = await authorizationRefusal(fetchImpl, authorizationEndpoint, resource, client, scope);
      if (refusal) failures.push(`${client.name} / ${source}: ${refusal}`);
    }
  }
  return { checked: clients.length * scopeSets.size + (cimdSupported ? 0 : cimdClientIds.length), failures };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const mcpUrl = process.argv[2] ?? process.env.MCP_URL;
  if (!mcpUrl) throw new Error('Usage: oauth-interop-probe.ts <mcp-url> (or MCP_URL).');
  const { checked, failures } = await probeOAuthInterop(mcpUrl);
  if (failures.length > 0) {
    console.error(`FAIL: ${failures.length}/${checked} OAuth client and scope combinations were refused at ${mcpUrl}`);
    console.error(failures.join('\n'));
    process.exitCode = 1;
  } else {
    console.log(`PASS: ${checked} OAuth client and scope combinations authorize at ${mcpUrl}`);
  }
}
