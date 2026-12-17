import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { assertCustomerFinding, assertCustomOutcomeFinding } from './customer-evidence.mjs';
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
const transient = error => (error?.status === 429 || error?.status >= 500) && !String(error?.code).startsWith('upstream_scope');
let lastError = '';
const lastErrorNote = () => (lastError ? ` (last error ${lastError})` : '');
async function findOne(requestId, filters, timeout) {
  const deadline = Date.now() + timeout;
  lastError = '';
  do {
    const result = await client.callTool({ name: 'list_findings', arguments: {
      firewall_id: process.env.CUSTOMER_FIREWALL_ID, metadata: [{ key: 'silmaril.request_id', value: requestId }], range: '1h', pageSize: 100, ...filters,
    } });
    if (result.isError) {
      const error = result.structuredContent?.error;
      lastError = `${error?.status ?? 'unknown'} ${error?.code ?? ''}`.trim();
      assert(transient(error), `MCP findings request failed: ${lastError}`);
    } else {
      // The compact projection must retain correlation to this exact customer request.
      const payload = result.structuredContent ?? JSON.parse(result.content.find(block => block.type === 'text').text);
      assert((payload.findings?.length ?? 0) <= 1, 'Request metadata matched ambiguous findings');
      const found = payload.findings?.find(row => row.finding_id);
      if (found) return found;
    }
    await new Promise(resolve => setTimeout(resolve, 2000));
  } while (Date.now() < deadline);
  return undefined;
}
async function inspect(found) {
  const detail = await client.callTool({ name: 'get_finding', arguments: {
    firewall_id: process.env.CUSTOMER_FIREWALL_ID, finding_id: found.finding_id,
    ...(found.region ? { region: found.region } : {}), reason: 'Automated customer acceptance: verify SDK evidence',
  } });
  assert(!detail.isError, 'Customer could not inspect the finding');
  return detail.structuredContent ?? JSON.parse(detail.content.find(block => block.type === 'text').text);
}
try {
  await client.connect(transport);
  const tools = await client.listTools();
  assert(tools.tools.some(tool => tool.name === 'list_findings'));
  const scenario = JSON.parse(readFileSync(process.env.CUSTOMER_SCENARIO_PATH, 'utf8'));
  const found = await findOne(process.env.CUSTOMER_REQUEST_ID, {}, 120_000);
  assert(found, `MCP did not return the SDK request evidence${lastErrorNote()}`);
  assertCustomerFinding(await inspect(found), {
    findingId: found.finding_id, firewallId: process.env.CUSTOMER_FIREWALL_ID,
    requestId: process.env.CUSTOMER_REQUEST_ID,
    expectedText: scenario.cases.find(item => item.id === 'injected-tool-response')?.text,
  });
  if (process.env.CUSTOMER_OTHER_FIREWALL_ID) {
    const other = await client.callTool({ name: 'list_findings', arguments: { firewall_id: process.env.CUSTOMER_OTHER_FIREWALL_ID, range: '1h' } });
    assert(other.isError, 'Customer principal accessed a different tenant');
    const error = other.structuredContent?.error;
    assert(error && [403, 404].includes(error.status), 'Tenant isolation must deny access explicitly');
  }
  const recorded = { finding_id: found.finding_id, request_id: process.env.CUSTOMER_REQUEST_ID };
  if (scenario.outcome_evidence) {
    const requestId = process.env.CUSTOMER_OUTCOME_REQUEST_ID;
    assert(requestId, 'Missing live customer prerequisite: CUSTOMER_OUTCOME_REQUEST_ID');
    const item = scenario.cases.find(candidate => candidate.id === scenario.outcome_evidence);
    assert(item?.expected_outcomes?.length === 1, 'The scenario evidence case must expect exactly one custom outcome');
    const [slug] = item.expected_outcomes;
    const prompt = scenario.outcomes?.find(rule => rule.slug === slug)?.prompt;
    assert(prompt, 'Missing shared scenario rule prompt');
    const outcome = await findOne(requestId, { riskClass: slug }, 300_000);
    if (!outcome) {
      const waitError = lastErrorNote();
      const untriaged = await findOne(requestId, {}, 10_000);
      assert.fail(untriaged
        ? `MCP custom outcome finding has risk class ${untriaged.risk_class ?? 'none'} and triage status ${untriaged.triage?.status ?? 'unknown'}, not ${slug}${waitError}`
        : `MCP found no custom outcome finding for the logged request${waitError || lastErrorNote()}`);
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
