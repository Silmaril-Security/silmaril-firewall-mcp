import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertCustomerFinding, assertCustomOutcomeFinding } from './customer-evidence.mjs';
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
