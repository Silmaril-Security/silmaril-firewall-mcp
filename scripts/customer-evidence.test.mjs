import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertCustomerFinding, assertCustomOutcomeFinding, assertTenantDenied, confirmedByFilter, describeFailure, thrownFailure, toolFailure, transient } from './customer-evidence.mjs';
const expected = { findingId: 'finding', firewallId: 'firewall', requestId: 'run-request', expectedText: 'controlled attack' };
const valid = () => ({ finding: { finding_id: 'finding', firewall_id: 'firewall', metadata: { silmaril: { request_id: 'run-request' } }, text: 'controlled attack' } });
test('exact correlated customer evidence passes', () => assertCustomerFinding(valid(), expected));
test('successful but missing evidence cannot pass', () => {
  for (const payload of [{}, { finding: null }, { finding: {} }]) assert.throws(() => assertCustomerFinding(payload, expected));
});
test('contains matches and unrelated findings cannot pass', () => {
  for (const change of [
    { finding_id: 'other' }, { firewall_id: 'other' }, { metadata: { silmaril: { request_id: 'run-request-extra' } } },
    { text: '' }, { text: 'unrelated payload' },
  ]) assert.throws(() => assertCustomerFinding({ finding: { ...valid().finding, ...change } }, expected));
});
const custom = () => ({ finding: { ...valid().finding, outcome_kind: 'custom', risk_class: 'release_date_change', outcomes: { release_date_change: 'Moves a release date.', license_change: 'Changes the license.' } } });
const customExpected = { ...expected, slug: 'release_date_change', prompt: 'Moves a release date.' };
test('custom outcome evidence carries its kind, risk class and evaluated prompt', () => assertCustomOutcomeFinding(custom(), customExpected));
test('custom outcome evidence without its triaged class or exact prompt cannot pass', () => {
  for (const change of [
    { outcome_kind: 'security' }, { risk_class: null }, { risk_class: 'license_change' }, { outcomes: null },
    { outcomes: { release_date_change: 'Another prompt.' } }, { outcomes: { license_change: 'Changes the license.' } },
    { finding_id: 'other' },
  ]) assert.throws(() => assertCustomOutcomeFinding({ finding: { ...custom().finding, ...change } }, customExpected));
  assert.throws(() => assertCustomOutcomeFinding({ finding: { ...custom().finding, outcomes: { release_date_change: '' } } }, { ...customExpected, prompt: '' }), /Missing shared scenario rule prompt/);
  assert.throws(() => assertCustomOutcomeFinding({ finding: { ...custom().finding, outcomes: null, outcomes_sha256: 'a'.repeat(64) } }, customExpected), /trimmed rule prompts/);
});
const httpError = (status, code) => Object.assign(new Error(`Error POSTing to endpoint: ${status}`), { status, data: { text: JSON.stringify({ error: { code, message: 'upstream' } }) } });
test('only rate limits, server errors and network failures are retried, never tenant-scope errors', () => {
  const tool = (status, code) => toolFailure({ isError: true, structuredContent: { error: { status, code, message: 'm' } } });
  assert.equal(transient(tool(429, 'rate_limited')), true);
  assert.equal(transient(tool(500, 'mcp_tool_error')), true);
  assert.equal(transient(tool(502, 'upstream_scope_mismatch')), false);
  assert.equal(transient(tool(403, 'forbidden')), false);
  assert.equal(transient(toolFailure({ isError: true, content: [{ type: 'text', text: 'Input validation error: riskClass' }] })), false);
  assert.equal(transient(thrownFailure(httpError(429, 'rate_limit_exceeded'))), true);
  assert.equal(transient(thrownFailure(httpError(503, 'mcp_access_validation_unavailable'))), true);
  assert.equal(transient(thrownFailure(httpError(502, 'upstream_scope_unverified'))), false);
  assert.equal(transient(thrownFailure(httpError(401, 'invalid_token'))), false);
  assert.equal(transient(thrownFailure(new TypeError('fetch failed'))), true);
  assert.equal(transient(thrownFailure(new TypeError('Cannot read properties of undefined'))), false);
  assert.equal(transient(thrownFailure(Object.assign(new Error('Request timed out'), { code: 'REQUEST_TIMEOUT' }))), true);
  assert.equal(transient(thrownFailure(Object.assign(new Error('Connection closed'), { code: 'CONNECTION_CLOSED' }))), false);
  assert.equal(transient(thrownFailure(new Error('unexpected'))), false);
});
test('failures keep the server reason, including validation errors with no structured content', () => {
  assert.equal(describeFailure(thrownFailure(httpError(503, 'mcp_access_validation_unavailable'))), '503 mcp_access_validation_unavailable upstream');
  assert.equal(describeFailure(toolFailure({ isError: true, content: [{ type: 'text', text: 'Input validation error: riskClass' }] })), 'Input validation error: riskClass');
  assert.equal(describeFailure(undefined), 'unknown');
});
test('only a denial from the tool itself counts as tenant isolation', () => {
  for (const status of [403, 404]) assertTenantDenied({ failure: toolFailure({ isError: true, structuredContent: { error: { status, code: 'forbidden' } } }) });
  assert.throws(() => assertTenantDenied({ result: {} }), /accessed a different tenant/);
  assert.throws(() => assertTenantDenied({ failure: thrownFailure(httpError(403, 'forbidden')) }), /deny access explicitly/);
  assert.throws(() => assertTenantDenied({ failure: toolFailure({ isError: true, structuredContent: { error: { status: 503, code: 'unavailable' } } }) }), /deny access explicitly/);
  assert.throws(() => assertTenantDenied({ failure: toolFailure({ isError: true, structuredContent: { error: { status: 403, code: 'upstream_error' } } }) }), /deny access explicitly/);
});
test('the unfiltered fallback is accepted only when the riskClass filter returns the same finding', () => {
  const candidate = { finding_id: 'custom', risk_class: 'release_date_change' };
  assert.equal(confirmedByFilter(candidate, [{ finding_id: 'custom' }])?.finding_id, 'custom');
  assert.equal(confirmedByFilter(candidate, []), undefined);
  assert.equal(confirmedByFilter(candidate, [{ finding_id: 'other' }]), undefined);
  assert.equal(confirmedByFilter(candidate, [{ finding_id: 'custom' }, { finding_id: 'custom' }]), undefined);
  assert.equal(confirmedByFilter(undefined, [{ finding_id: 'custom' }]), undefined);
});
test('a socket error under the transport is retried', () => {
  assert.equal(transient(thrownFailure(Object.assign(new TypeError('terminated'), { cause: { code: 'UND_ERR_SOCKET' } }))), true);
  assert.equal(transient(thrownFailure(Object.assign(new Error('read failed'), { cause: { code: 'ECONNRESET' } }))), true);
  assert.equal(transient(thrownFailure(Object.assign(new Error('bad'), { cause: { code: 'ERR_INVALID_ARG' } }))), false);
});
