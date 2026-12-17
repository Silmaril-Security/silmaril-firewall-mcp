import assert from 'node:assert/strict';

export function assertCustomerFinding(payload, { findingId, firewallId, requestId, expectedText }) {
  const finding = payload?.finding;
  assert(finding && typeof finding === 'object', 'MCP returned no finding evidence');
  assert(finding.finding_id === findingId, 'MCP evidence identified a different finding');
  assert(finding.firewall_id === firewallId, 'MCP evidence identified a different firewall');
  assert(finding.metadata?.silmaril?.request_id === requestId, 'MCP evidence request correlation was not exact');
  assert(typeof finding.text === 'string' && finding.text.trim(), 'MCP finding payload was unavailable');
  assert(typeof expectedText === 'string' && expectedText.length > 0, 'Missing shared scenario expectation');
  assert(finding.text.includes(expectedText), 'MCP finding did not contain the controlled customer input');
}

export function assertCustomOutcomeFinding(payload, { slug, prompt, ...expected }) {
  assertCustomerFinding(payload, expected);
  const finding = payload.finding;
  assert(finding.outcome_kind === 'custom', 'MCP evidence did not record a custom outcome');
  assert(finding.risk_class === slug, 'MCP evidence did not carry the custom risk class');
  assert(typeof prompt === 'string' && prompt.length > 0, 'Missing shared scenario rule prompt');
  const outcomes = finding.outcomes;
  assert(outcomes || !finding.outcomes_sha256, 'MCP evidence carried only the digest of the trimmed rule prompts');
  assert(outcomes && Object.hasOwn(outcomes, slug) && outcomes[slug] === prompt, 'MCP evidence did not carry the evaluated rule prompt');
}

export function toolFailure(result) {
  const error = result?.structuredContent?.error;
  if (error) return { source: 'tool', status: error.status, code: error.code, message: error.message };
  return { source: 'tool', message: result?.content?.find(block => block.type === 'text')?.text ?? 'no error detail' };
}

const socketCodes = new Set(['ECONNRESET', 'ETIMEDOUT', 'EPIPE', 'UND_ERR_SOCKET', 'UND_ERR_BODY_TIMEOUT']);

export function thrownFailure(error) {
  if (typeof error?.status === 'number') {
    let body;
    try { body = JSON.parse(error.data?.text ?? '')?.error; } catch { body = undefined; }
    return { source: 'transport', status: error.status, code: body?.code, message: body?.message ?? error.message };
  }
  const network = error?.code === 'REQUEST_TIMEOUT' || (error?.name === 'TypeError' && error?.message === 'fetch failed')
    || socketCodes.has(error?.cause?.code);
  return { source: 'transport', code: error?.code ?? error?.name, message: error?.message, network };
}

export function transient(failure) {
  const retryable = failure?.network === true || failure?.status === 429 || failure?.status >= 500;
  return retryable && !String(failure?.code ?? '').startsWith('upstream_scope');
}

export function confirmedByFilter(candidate, filteredRows) {
  return candidate && filteredRows.length === 1 && filteredRows[0].finding_id === candidate.finding_id ? filteredRows[0] : undefined;
}

export function assertTenantDenied({ failure }) {
  assert(failure, 'Customer principal accessed a different tenant');
  const denied = failure.source === 'tool' && [403, 404].includes(failure.status) && !String(failure.code ?? '').startsWith('upstream_');
  assert(denied, `Tenant isolation must deny access explicitly, got ${describeFailure(failure)}`);
}

export function describeFailure(failure) {
  return [failure?.status, failure?.code, failure?.message].filter(part => part !== undefined && part !== '').join(' ') || 'unknown';
}
