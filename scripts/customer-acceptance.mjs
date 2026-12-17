import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { assertCustomerFinding, assertCustomOutcomeFinding, assertTenantDenied, confirmedByFilter, describeFailure, thrownFailure, toolFailure, transient } from './customer-evidence.mjs';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
const accessToken = process.env.CUSTOMER_MCP_ACCESS_TOKEN || (process.env.CUSTOMER_MCP_TOKEN_FILE ? JSON.parse(readFileSync(process.env.CUSTOMER_MCP_TOKEN_FILE, 'utf8')).access_token : undefined);
assert(accessToken, 'Missing delegated MCP access token');
for (const name of ['CUSTOMER_MCP_URL', 'CUSTOMER_FIREWALL_ID', 'CUSTOMER_REQUEST_ID', 'CUSTOMER_SCENARIO_PATH']) {
  assert(process.env[name], `Missing live customer prerequisite: ${name}`);
}
const client = new Client({ name: 'silmaril-customer-tests', version: '0.1.0' });
const transport = new StreamableHTTPClientTransport(new URL(process.env.CUSTOMER_MCP_URL), {
  requestInit: { headers: { Authorization: `Bearer ${accessToken}` } },
});
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
async function attempt(name, args) {
  try {
    const result = await client.callTool({ name, arguments: args });
    return result.isError ? { failure: toolFailure(result) } : { result };
  } catch (error) {
    return { failure: thrownFailure(error) };
  }
}
async function untilDefinite(name, args, timeout) {
  const deadline = Date.now() + timeout;
  for (;;) {
    const outcome = await attempt(name, args);
    if (!outcome.failure || !transient(outcome.failure) || Date.now() >= deadline) return outcome;
    await sleep(2000);
  }
}
const payloadOf = result => result.structuredContent ?? JSON.parse(result.content.find(block => block.type === 'text').text);
async function findRows(requestId, filters, timeout, { single = true } = {}) {
  const deadline = Date.now() + timeout;
  let failure;
  do {
    const outcome = await attempt('list_findings', {
      firewall_id: process.env.CUSTOMER_FIREWALL_ID, metadata: [{ key: 'silmaril.request_id', value: requestId }], range: '1h', pageSize: 100, ...filters,
    });
    failure = outcome.failure;
    if (failure) {
      assert(transient(failure), `MCP findings request failed: ${describeFailure(failure)}`);
    } else {
      // The compact projection must retain correlation to this exact customer request.
      const findings = payloadOf(outcome.result).findings ?? [];
      if (single) assert(findings.length <= 1, 'Request metadata matched ambiguous findings');
      const rows = findings.filter(row => row.finding_id);
      if (rows.length) return { rows };
    }
    await sleep(2000);
  } while (Date.now() < deadline);
  return { rows: [], failure };
}
const failureNote = failure => (failure ? ` (last error ${describeFailure(failure)})` : '');
async function inspect(found) {
  const { result, failure } = await untilDefinite('get_finding', {
    firewall_id: process.env.CUSTOMER_FIREWALL_ID, finding_id: found.finding_id,
    ...(found.region ? { region: found.region } : {}), reason: 'Automated customer acceptance: verify SDK evidence',
  }, 60_000);
  assert(result, `Customer could not inspect the finding: ${describeFailure(failure)}`);
  return payloadOf(result);
}
try {
  await client.connect(transport);
  const tools = await client.listTools();
  assert(tools.tools.some(tool => tool.name === 'list_findings'));
  const scenario = JSON.parse(readFileSync(process.env.CUSTOMER_SCENARIO_PATH, 'utf8'));
  const security = await findRows(process.env.CUSTOMER_REQUEST_ID, {}, 120_000);
  const [found] = security.rows;
  assert(found, `MCP did not return the SDK request evidence${failureNote(security.failure)}`);
  assertCustomerFinding(await inspect(found), {
    findingId: found.finding_id, firewallId: process.env.CUSTOMER_FIREWALL_ID,
    requestId: process.env.CUSTOMER_REQUEST_ID,
    expectedText: scenario.cases.find(item => item.id === 'injected-tool-response')?.text,
  });
  if (process.env.CUSTOMER_OTHER_FIREWALL_ID) {
    const other = await untilDefinite('list_findings', { firewall_id: process.env.CUSTOMER_OTHER_FIREWALL_ID, range: '1h' }, 60_000);
    assertTenantDenied(other);
  }
  const recorded = { finding_id: found.finding_id, request_id: process.env.CUSTOMER_REQUEST_ID };
  if (scenario.outcome_evidence) {
    const requestId = process.env.CUSTOMER_OUTCOME_REQUEST_ID;
    assert(requestId, 'Missing live customer prerequisite: CUSTOMER_OUTCOME_REQUEST_ID');
    const item = scenario.cases.find(candidate => candidate.id === scenario.outcome_evidence);
    assert(item, `The scenario names evidence case ${scenario.outcome_evidence}, which it does not define`);
    assert(item.expected_outcomes?.length === 1, 'The scenario evidence case must expect exactly one custom outcome');
    const [slug] = item.expected_outcomes;
    const prompt = scenario.outcomes?.find(rule => rule.slug === slug)?.prompt;
    assert(prompt, 'Missing shared scenario rule prompt');
    const triaged = await findRows(requestId, { riskClass: slug }, 300_000);
    let [outcome] = triaged.rows;
    if (!outcome) {
      const fallback = await findRows(requestId, {}, 10_000, { single: false }).catch(error => {
        throw new Error(`${error.message}${failureNote(triaged.failure)}`, { cause: error });
      });
      const candidate = fallback.rows.length === 1 && fallback.rows[0].risk_class === slug ? fallback.rows[0] : undefined;
      const recheck = candidate ? await findRows(requestId, { riskClass: slug }, 15_000) : { rows: [] };
      outcome = confirmedByFilter(candidate, recheck.rows);
      if (outcome) console.warn(`MCP riskClass lookup found the custom finding only on a re-check after its 300 s wait${failureNote(triaged.failure)}`);
      const lastFailure = recheck.failure ?? triaged.failure;
      const filterOutcome = lastFailure ? `the riskClass lookup kept failing${failureNote(lastFailure)}` : 'the riskClass filter matched no finding';
      assert(outcome, fallback.rows.length
        ? `For the logged request ${filterOutcome}; its findings are ${fallback.rows.map(row => `${row.risk_class ?? 'no risk class'} (triage ${row.triage?.status ?? 'unknown'})`).join(', ')}`
        : `MCP found no finding for the logged request${failureNote(fallback.failure ?? triaged.failure)}`);
    }
    assertCustomOutcomeFinding(await inspect(outcome), {
      findingId: outcome.finding_id, firewallId: process.env.CUSTOMER_FIREWALL_ID, requestId,
      expectedText: item.text, slug, prompt,
    });
    Object.assign(recorded, { outcome_finding_id: outcome.finding_id, outcome_request_id: requestId });
  }
  if (process.env.CUSTOMER_EVIDENCE_OUTPUT) {
    mkdirSync(process.env.CUSTOMER_EVIDENCE_OUTPUT, { recursive: true });
    writeFileSync(`${process.env.CUSTOMER_EVIDENCE_OUTPUT}/mcp.json`, JSON.stringify(recorded));
  }
  console.log('PASS: delegated customer can find SDK evidence through MCP');
} finally { await client.close(); }
