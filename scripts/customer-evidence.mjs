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

const networkCodes = new Set(['REQUEST_TIMEOUT', 'CONNECTION_CLOSED']);

export function toolFailure(result) {
  const error = result?.structuredContent?.error;
  if (error) return { status: error.status, code: error.code, message: error.message };
  return { message: result?.content?.find(block => block.type === 'text')?.text ?? 'no error detail' };
}

export function thrownFailure(error) {
  if (typeof error?.status === 'number') {
    let body;
    try { body = JSON.parse(error.data?.text ?? '')?.error; } catch { body = undefined; }
    return { status: error.status, code: body?.code, message: body?.message ?? error.message };
  }
  const network = networkCodes.has(error?.code) || ['TypeError', 'AbortError', 'TimeoutError'].includes(error?.name);
  return { code: error?.code ?? error?.name, message: error?.message, network };
}

export function transient(failure) {
  const retryable = failure?.network === true || failure?.status === 429 || failure?.status >= 500;
  return retryable && !String(failure?.code ?? '').startsWith('upstream_scope');
}

export function describeFailure(failure) {
  return [failure?.status, failure?.code, failure?.message].filter(part => part !== undefined && part !== '').join(' ') || 'unknown';
}
