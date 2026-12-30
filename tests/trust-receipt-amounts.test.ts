// SPDX-License-Identifier: Apache-2.0
/**
 * Amounts through the whole life of a Trust Receipt, against the real route handlers.
 *
 * Every step hashes the action again: the mint, the approver's passkey, the signed
 * evidence, the attested execution. Signed material holds whole numbers only, so one
 * step that forgets the cents leaves a payment that nobody can approve, or one that is
 * reported as drift after the money has moved.
 */
import crypto from 'node:crypto';
import { describe, expect, it, type TestContext } from 'vitest';
import { signUp, startService } from './helpers/trust-receipt-service.js';
import { verifyReceipt } from '@emilia-protocol/verify';
import { POST as precheckPaymentRelease } from '../app/api/v1/adapters/fin/payment-release/precheck/route.js';
import { getServiceClient } from '../lib/supabase.js';

const APPROVER = 'ep:approver:jchen-controller';

/** An organization with an agent and an approver, and the service they use. */
async function setting({ onTestFinished }: TestContext) {
  const organization = await signUp(APPROVER);
  const service = await startService();
  onTestFinished(service.stop);

  const headers = { authorization: `Bearer ${organization.apiKey}`, 'content-type': 'application/json' };
  const answer = async (response: Response) => ({ http: response.status, ...(await response.json()) });
  const get = async (path: string) => answer(await fetch(service.url + path, { headers }));
  const post = async (path: string, body: object) => answer(await fetch(service.url + path, { method: 'POST', headers, body: JSON.stringify(body) }));
  return {
    ...organization,
    url: service.url,
    get,
    post,
    /** The two ways to a receipt. */
    mint: {
      'trust-receipts': (action: object) => post('/api/v1/trust-receipts', {
        action_type: 'ai_agent_payment_action', target_resource_id: 'invoice-1', currency: 'USD', ...action,
      }),
      'the payment-release adapter': async (action: object) => answer(await precheckPaymentRelease(new Request('https://www.emiliaprotocol.ai/', {
        method: 'POST',
        headers,
        body: JSON.stringify({ payment_instruction_id: 'invoice-1', currency: 'USD', before_state: {}, after_state: {}, ...action }),
      }) as any)),
    },
    /** Puts a ceiling on the grant of the agent, or of the approver. */
    limit: (subject_type: 'agent' | 'human_approver', max_amount_usd: number) => getServiceClient()
      .from('authorities').update({ max_amount_usd }).eq('organization_id', organization.organizationId).eq('subject_type', subject_type),
  };
}

/** From the request for a signoff to the consumed receipt. */
async function approveAndConsume({ url, decide, get, post }: Awaited<ReturnType<typeof setting>>, { receipt_id, action_hash, canonical_action }: Record<string, any>) {
  const { signoff_id } = await post('/api/v1/signoffs/request', { receipt_id, approver_id: APPROVER });
  const link = `${url}/signoff/${signoff_id}`;
  const page = await (await fetch(link)).text();
  await decide(link, 'approved');

  const path = `/api/v1/trust-receipts/${receipt_id}`;
  expect(await post(`${path}/consume`, { action_hash, executing_system: 'bank' })).toMatchObject({ http: 200, status: 'consumed' });

  const { document, public_key } = await get(`${path}/evidence`);
  expect(verifyReceipt(document, public_key)).toMatchObject({ valid: true });
  expect(document.payload.claim.canonical_action).toEqual(canonical_action);
  return {
    /** What the approver saw before the decision. */
    page,
    /** The executor reports what it did, with the JSON numbers it used. */
    attest: (observed: object) => post(`${path}/execution`, {
      executing_system: 'bank', executed_action: canonical_action, observed_action: { ...canonical_action, ...observed },
    }),
  };
}

describe.each(['trust-receipts', 'the payment-release adapter'] as const)('minted through %s', (route) => {
  it.for<[amount: number, approved: number | string]>([
    [5, 5],
    [82000, 82000],
    [129.99, '129.99'],
    [82000.5, '82000.5'],
    [0.1, '0.1'],
  ])('an amount of %d is approved, consumed, signed and attested', async ([amount, approved], test) => {
    const service = await setting(test);
    const receipt = await service.mint[route]({ amount });
    expect(receipt).toMatchObject({ http: 201, required_assurance: 'A', canonical_action: { amount: approved } });

    const { page, attest } = await approveAndConsume(service, receipt);
    expect(page).toContain(`>USD ${approved}<`);
    expect(await attest({ amount })).toMatchObject({ http: 201, binding_status: 'match' });
  });

  it('takes whole amounts up to 2^53 - 1', async (test) => {
    const amount = Number.MAX_SAFE_INTEGER;
    expect(await (await setting(test)).mint[route]({ amount })).toMatchObject({ http: 201, canonical_action: { amount } });
  });

  it.for([2 ** 53, 2 ** 53 + 2, 1e21, 0.1 + 0.2, 1234567890.123456, 0.0000001])('refuses %d and says why', async (amount, test) => {
    const { mint } = await setting(test);
    const refusal = {
      http: 400,
      type: expect.stringMatching(/\/invalid_amount$/),
      detail: 'amount must be a whole number of at most 9007199254740991, or have at most 15 digits and 6 decimals, such as 129.99',
    };
    expect(await mint[route]({ amount })).toMatchObject(refusal);
    expect(await mint[route]({ amount: -amount })).toMatchObject(refusal);
  });
});

describe.each(['trust-receipts', 'the payment-release adapter'] as const)('the two states of a request to %s', (route) => {
  it('may hold any decimal, and no whole number that JSON no longer holds exactly', async (test) => {
    const { mint } = await setting(test);
    const ask = (states: object) => mint[route]({ amount: 5, before_state: {}, after_state: {}, ...states });
    expect(await ask({ before_state: { balance: 0.1234567 }, after_state: { rows: [{ balance: 2 ** 53 - 1 }] } }))
      .toMatchObject({ receipt_id: expect.any(String) });
    expect(await ask({ after_state: { rows: [{ balance: 2 ** 53 }] } })).toMatchObject({
      http: 400,
      type: expect.stringMatching(/\/invalid_after_state$/),
      detail: `after_state.rows[0].balance must not be a whole number above ${Number.MAX_SAFE_INTEGER}`,
    });
    expect(await ask({ before_state: { balance: -(2 ** 60) } })).toMatchObject({ http: 400, type: expect.stringMatching(/\/invalid_before_state$/) });
  });
});

it('treats a benefit amount alike', async (test) => {
  const service = await setting(test);
  const override = (benefit_amount: number) => service.mint['trust-receipts']({ action_type: 'gov.eligibility_override', benefit_amount });
  expect(await override(2 ** 53)).toMatchObject({ http: 400, type: expect.stringMatching(/\/invalid_benefit_amount$/) });

  const receipt = await override(412.35);
  expect(receipt.canonical_action.benefit_amount).toBe('412.35');
  const { attest } = await approveAndConsume(service, receipt);
  expect(await attest({ benefit_amount: 412.35 })).toMatchObject({ http: 201, binding_status: 'match' });
});

it('reports drift when the executor paid another amount', async (test) => {
  const service = await setting(test);
  const { attest } = await approveAndConsume(service, await service.mint['trust-receipts']({ amount: 129.99 }));
  expect(await attest({ amount: 129.98 })).toMatchObject({ http: 409, execution_binding_check: { missing_fields: [], mismatched_fields: ['amount'] } });
});

it.for<[amount: number, version: string]>([
  [82000, 'EP-AUTHORITY-REGISTRY-v1'],
  [129.99, 'EP-AUTHORITY-REGISTRY-v2'],
])('lets a verifier derive the authority hash of %d from the receipt', async ([amount, version], test) => {
  const { canonical_action: action } = await (await setting(test)).mint['trust-receipts']({ amount });
  // The record of docs/EP-AUTHORITY-REGISTRY-SPEC.md, its members in canonical order.
  const record = {
    '@version': version, action_type: action.action_type, amount: action.amount, authority_id: action.authority.authority_id,
    currency: 'USD', issued_at: action.requested_at, max_amount_usd: null, policy_hash: action.policy_hash, registry_epoch: 1,
    role: 'treasury', scope: null, subject_ref: action.actor_id, verdict: 'authorized',
  };
  expect(action.authority.authority_result_hash)
    .toBe(`sha256:${crypto.createHash('sha256').update(JSON.stringify(record)).digest('hex')}`);
});

describe('a ceiling with cents', () => {
  const authorized = { http: 201, authority: { authority_verdict: 'authorized' } };
  const refused = (verdict: string) => ({ http: 403, detail: expect.stringContaining(`(${verdict})`) });

  it('admits an amount up to it and refuses one cent more', async (test) => {
    const { mint, limit } = await setting(test);
    await limit('agent', 1000.5);
    expect(await mint['trust-receipts']({ amount: 5 })).toMatchObject(authorized);
    expect(await mint['trust-receipts']({ amount: 1000.5 })).toMatchObject(authorized);
    expect(await mint['trust-receipts']({ amount: 1000.51 })).toMatchObject(refused('amount_exceeded'));
  });

  it('on one grant does not stop the rest of the organization', async (test) => {
    const { mint, limit } = await setting(test);
    await limit('human_approver', 250.5);
    expect(await mint['trust-receipts']({ amount: 5 })).toMatchObject(authorized);
  });

  it('still fails closed where no JSON number can state it exactly', async (test) => {
    const { mint, limit } = await setting(test);
    await limit('agent', 2 ** 53);
    expect(await mint['trust-receipts']({ amount: 5 })).toMatchObject(refused('registry_unavailable'));
  });
});
