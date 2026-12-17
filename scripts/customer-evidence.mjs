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
