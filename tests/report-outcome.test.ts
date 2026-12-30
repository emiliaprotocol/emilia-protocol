// SPDX-License-Identifier: Apache-2.0
/**
 * What the MCP server records after an approved action, end to end.
 *
 * The bundle runs as it ships, over the MCP protocol, against the real route handlers
 * and an approver with a passkey. Between the two is a line that a test can cut, to see
 * what the agent is told when no answer comes.
 *
 * Every report, every evidence packet and every answer in these tests is also compared
 * with the two published API descriptions.
 */
import { describe, expect, it, type TestContext } from 'vitest';
import { apiDescription } from './helpers/api-description.js';
import { startAgent, startLine } from './helpers/mcp-agent.js';
import { signUp, startService } from './helpers/trust-receipt-service.js';

const APPROVER = 'ep:approver:jchen-controller';
const PAYMENT = { target_resource_id: 'invoice-1', amount: 82000, currency: 'USD', destination: 'acct_9' };
const API_DESCRIPTIONS = ['openapi.yaml', 'docs/api/govguard-v1.yaml']
  .map((file) => apiDescription(file, /trust-receipts\/\{receiptId\}\/(execution|evidence)$/));

/** A payment that the approver has approved with the passkey, and that nobody has used yet. */
async function approvedPayment(test: TestContext, env: Record<string, string> = {}) {
  const organization = await signUp(APPROVER);
  const service = await startService();
  const line = await startLine(test, service.url);
  test.onTestFinished(() => {
    service.stop();
    expect(service.exchanges.flatMap((exchange) => API_DESCRIPTIONS.flatMap((differences) => differences(exchange)))).toEqual([]);
  });
  const agent = await startAgent(test, { EP_BASE_URL: line.url, EP_API_KEY: organization.apiKey, EP_APPROVER_ID: APPROVER, ...env });

  /** Ask for the payment. `link` leads the approver to the page. */
  const ask = async () => {
    const held = await agent.use('ep_guard_action', { organization_id: organization.organizationId, action_type: 'ai_agent_payment_action', ...PAYMENT });
    const told = (name: string) => new RegExp(`^${name}: (.+)$`, 'm').exec(held)![1];
    return { receipt_id: told('receipt_id'), action_hash: told('action_hash'), link: told('approve_at').replace(line.url, service.url) };
  };
  const { receipt_id, action_hash, link } = await ask();
  await organization.decide(link, 'approved');

  const call = async (step: string, body?: unknown) => {
    const response = await fetch(`${service.url}/api/v1/trust-receipts/${receipt_id}${step}`, {
      method: body ? 'POST' : 'GET', body: body && JSON.stringify(body), headers: { authorization: `Bearer ${organization.apiKey}` },
    });
    return { status: response.status, body: await response.json() };
  };
  return {
    agent, service, line, receipt_id, action_hash, ask, call,
    status: () => agent.use('ep_check_signoff', { receipt_id }),
    report: (values: Record<string, unknown>) => agent.use('ep_report_outcome', { receipt_id, ...values }),
    /** The customer's own executor uses the approval up, as it should. */
    execute: async () => { expect((await call('/consume', { action_hash, executing_system: 'billing-executor' })).status).toBe(200); },
    evidence: async () => (await call('/evidence')).body,
    /** The reports the service has on file. */
    onFile: async () => (await call('/evidence')).body.timeline.map(({ event }: any) => event).filter((event: string) => /execut/.test(event)),
  };
}
const NOT_REPORTED = /^outcome: used, outcome not reported\./m;

describe.concurrent('the status of an approved action', { timeout: 60_000 }, () => {
  it('shows what was approved, by whom, when it was used, and that nobody has reported', async (test) => {
    const payment = await approvedPayment(test);
    const before = await payment.status();
    expect(before).toMatch(/^APPROVED_PENDING_CONSUME/);
    expect(before).toMatch(/^approved: .*action_type "ai_agent_payment_action".*amount 82000.*currency "USD"/m);
    expect(before).toMatch(/payment_address "acct_9"/);
    expect(before).toMatch(/^approved_by: ep:approver:jchen-controller at 20\S+, on their own device$/m);
    expect(before).toMatch(/^used: not yet$/m);
    expect(before).not.toMatch(/^outcome:/m);

    await payment.execute();
    const after = await payment.status();
    expect(after).toMatch(/^CONSUMED/);
    expect(after).toMatch(/^used: 20\S+ by "billing-executor"$/m);
    expect(after).toMatch(NOT_REPORTED);
  });
});

describe.concurrent('ep_report_outcome', { timeout: 60_000 }, () => {
  it('records what ran as a statement of the reporter, and sends the stated values and nothing else', async (test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    const answer = await payment.report({ ...PAYMENT, reference: 'pay_7F3' });
    expect(answer).toMatch(/^RECORDED — reported as done\./);
    expect(answer).toMatch(/^outcome: reported as done at 20\S+ by agent-\S+ \(reference "pay_7F3"\)$/m);
    expect(answer).toMatch(/^ {2}stated, as approved: target_resource_id, amount, currency, payment_address$/m);
    expect(answer).toMatch(/This is the statement of whoever reported it\./);
    expect(answer).not.toMatch(/not stated/);
    expect(await payment.status()).toMatch(/^outcome: reported as done/m);

    const sent = payment.service.exchanges.find(({ request }) => request.endsWith('/execution'))!;
    expect(sent).toMatchObject({ status: 201, answer: { status: 'executed', binding_status: 'match', not_stated: [] } });
    expect(sent.sent).toEqual({
      observed_action: { target_resource_id: 'invoice-1', amount: 82000, currency: 'USD', payment_address: 'acct_9' },
      execution_id: 'pay_7F3',
    });
    // The agent reported. The customer's executor ran it, and the record keeps the two apart.
    const { execution } = await payment.evidence();
    expect(execution).toMatchObject({ basis: 'reporter_statement', executing_system: 'billing-executor', reported_by: expect.stringMatching(/^agent-/) });
  });

  it('says "not stated" for a value the agent leaves out, and does not call it a match', async (test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    const answer = await payment.report({ target_resource_id: 'invoice-1', amount: 82000 });
    expect(answer).toMatch(/^ {2}stated, as approved: target_resource_id, amount$/m);
    expect(answer).toMatch(/^ {2}not stated: .*currency/m);
    expect(answer).toMatch(/^ {2}not stated: .*payment_address/m);
    expect(payment.service.exchanges.find(({ request }) => request.endsWith('/execution'))!.answer.binding_status).toBe('partly_stated');
  });

  it('records a difference as a difference, with both values', async (test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    const answer = await payment.report({ ...PAYMENT, amount: 92000 });
    expect(answer).toMatch(/^DIFFERENT — what you reported is not what was approved\. It is recorded as a difference, not as done\./);
    expect(answer).toMatch(/^ {2}different: amount approved 82000, reported 92000$/m);
    expect(await payment.onFile()).toEqual(['guard.trust_receipt.execution_drift']);

    // Repeating the approved values afterwards does not turn it into a match.
    expect(await payment.report(PAYMENT)).toMatch(/^ALREADY REPORTED — nothing was changed\.[^]*DIFFERENT from what was approved/);
    expect(await payment.status()).toMatch(/^outcome: reported as DIFFERENT from what was approved/m);
  });

  it('keeps the first report', async (test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    await payment.report(PAYMENT);
    expect(await payment.report({ ...PAYMENT, amount: 1 })).toMatch(/^ALREADY REPORTED[^]*^outcome: reported as done/m);
    expect(await payment.onFile()).toEqual(['guard.trust_receipt.executed']);
  });

  it('records nothing while the approval has not been used, or when no value is stated', async (test) => {
    const payment = await approvedPayment(test);
    expect(await payment.report(PAYMENT)).toMatch(/^NOT RECORDED — this approval has not been used/);
    await payment.execute();
    expect(await payment.report({ reference: 'pay_7F3' })).toMatch(/^NOT RECORDED — you stated no value\./);
    expect(await payment.onFile()).toEqual([]);
    expect(await payment.status()).toMatch(NOT_REPORTED);
  });

  it('can be repeated after a lost answer, and still keeps one report', async (test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    payment.line.cut = 'after';
    expect(await payment.report(PAYMENT)).toMatch(/^NOT CONFIRMED — the report may not have been recorded[^]*Call ep_report_outcome again with the same values\. Only one report is kept\./);
    payment.line.cut = null;
    expect(await payment.report(PAYMENT)).toMatch(/^ALREADY REPORTED[^]*^outcome: reported as done/m);
    expect(await payment.onFile()).toEqual(['guard.trust_receipt.executed']);
  });

  it('does not claim a report that never arrived', async (test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    payment.line.cut = 'before';
    expect(await payment.report(PAYMENT)).toMatch(/^NOT CONFIRMED/);
    payment.line.cut = null;
    expect(await payment.status()).toMatch(NOT_REPORTED);
    expect(await payment.report(PAYMENT)).toMatch(/^RECORDED/);
  });

  it('refuses a slip of form without recording it as a difference', async (test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    expect(await payment.report({ ...PAYMENT, currency: 'usd' })).toBe('Error: currency must be a three-letter uppercase code.');
    expect(await payment.report({ ...PAYMENT, amount: '82000' })).toBe('Error: amount must be a number, as in the approved action.');
    expect(await payment.onFile()).toEqual([]);
    expect(await payment.report(PAYMENT)).toMatch(/^RECORDED/);
  });

  it('does not say "not reported" when the service is too old to tell', async (test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    // It asks for the complete action, and its evidence has neither the values nor the report.
    payment.line.change = (url, answer) => {
      if (url.endsWith('/execution')) return { status: 400, body: { type: 'https://emiliaprotocol.ai/errors/missing_executed_action' } };
      const { execution, action: { approved_values, ...action } = {} as any, ...evidence } = answer.body;
      return url.endsWith('/evidence') ? { status: 200, body: { ...evidence, action } } : answer;
    };
    expect(await payment.report(PAYMENT)).toMatch(/^NOT RECORDED — this EMILIA service does not take such reports yet\./);
    const status = await payment.status();
    expect(status).toMatch(/^approved: not shown by this EMILIA service$/m);
    expect(status).toMatch(/^outcome: this EMILIA service does not show whether one was reported\.$/m);
    expect(status).not.toMatch(NOT_REPORTED);
  });

  it('passes an outcome it does not know on by name, and not as done', async (test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    await payment.report(PAYMENT);
    payment.line.change = (url, { status, body }) => (
      { status, body: url.endsWith('/evidence') ? { ...body, execution: { ...body.execution, status: 'indeterminate' } } : body });
    expect(await payment.status()).toMatch(/^outcome: reported as indeterminate at 20/m);
  });

  it('is refused for the key of another organization', async (test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    const stranger = await startAgent(test, { EP_BASE_URL: payment.line.url, EP_API_KEY: (await signUp(APPROVER)).apiKey });
    expect(await stranger.use('ep_report_outcome', { receipt_id: payment.receipt_id, ...PAYMENT })).toMatch(/^Error: Trust receipt \S+ not found/);
    expect(await payment.onFile()).toEqual([]);
  });
});

describe.concurrent('an approver who is asked again', { timeout: 60_000 }, () => {
  it('sees that the same payment was approved before, and what is known about it', async (test) => {
    const payment = await approvedPayment(test);
    const askAgain = async () => (await fetch((await payment.ask()).link)).text();
    expect(await askAgain()).toMatch(/There is another approval for this that can still be used\.<.*USD 82000\. Approved and not used yet\./);

    await payment.execute();
    const unreported = await askAgain();
    expect(unreported).toContain('An approval for this was already used, and it is not known whether it ran.');
    expect(unreported).toMatch(/ UTC by billing-executor\. USD 82000\. Nobody has reported whether it ran\./);

    await payment.report(PAYMENT);
    expect(await askAgain()).toMatch(/An approval for this was already used\.<.*It was reported as done\./);
  });

  it.for([
    [{ outcome: 'indeterminate', reason: 'TimeoutError' }, /It may have run\. Whoever carried it out does not know\./],
    [{ outcome: 'not_executed', reason: 'refused_by_provider', execution_id: 'err_402' }, /It was reported that nothing ran\./],
  ] as const)('sees the outcome %j', async ([report, text], test) => {
    const payment = await approvedPayment(test);
    await payment.execute();
    expect((await payment.call('/execution', report)).status).toBe(201);
    expect(await (await fetch((await payment.ask()).link)).text()).toMatch(text);
    const { execution } = await payment.evidence();
    expect(execution).toMatchObject({ status: report.outcome, reason: report.reason, basis: 'reporter_statement', binding_status: null, different: [] });
  });
});

describe.concurrent('ep_consume_approval', { timeout: 60_000 }, () => {
  it('is neither offered nor carried out unless the operator allows it', async (test) => {
    const { agent, receipt_id, action_hash, status } = await approvedPayment(test);
    expect(await agent.tools()).toEqual(['ep_guard_action', 'ep_check_signoff', 'ep_report_outcome', 'ep_verify_receipt']);
    expect(await status()).not.toMatch(/ep_consume_approval/);
    expect(await agent.use('ep_consume_approval', { receipt_id, action_hash, EP_ALLOW_AGENT_CONSUME: 'true' }))
      .toMatch(/^Error: on this server the agent does not use approvals up\./);
    expect(await status()).toMatch(/^used: not yet$/m);
  });

  it('uses the approval up once where the operator allows it, for a report that follows', async (test) => {
    const payment = await approvedPayment(test, { EP_ALLOW_AGENT_CONSUME: 'true' });
    const { agent, receipt_id, action_hash } = payment;
    expect(await agent.tools()).toContain('ep_consume_approval');
    expect(await payment.status()).toMatch(/call ep_consume_approval with this receipt_id and action_hash right before you run it/);

    expect(await agent.use('ep_consume_approval', { receipt_id, action_hash: '0'.repeat(64) })).toMatch(/^NOT CONSUMED — .*\n.*\nDo NOT execute the action\./);
    const used = await agent.use('ep_consume_approval', { receipt_id, action_hash });
    expect(used).toMatch(/^CONSUMED — the approval is used up\. Run exactly this action now, once\./);
    expect(used).toMatch(/^used: 20\S+ by "mcp-agent"$/m);
    expect(await agent.use('ep_consume_approval', { receipt_id, action_hash })).toMatch(/^NOT CONSUMED — Receipt has already been consumed/);
    expect(await payment.report(PAYMENT)).toMatch(/^RECORDED/);
  });

  it('tells the agent not to act when no answer comes', async (test) => {
    const payment = await approvedPayment(test, { EP_ALLOW_AGENT_CONSUME: 'true' });
    payment.line.cut = 'after';
    expect(await payment.agent.use('ep_consume_approval', { receipt_id: payment.receipt_id, action_hash: payment.action_hash }))
      .toMatch(/^NOT CONFIRMED — the approval may or may not be used up[^]*Do NOT execute the action\./);
    payment.line.cut = null;
    expect(await payment.status()).toMatch(NOT_REPORTED);
  });
});
