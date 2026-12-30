// SPDX-License-Identifier: Apache-2.0
// Every GovGuard/FinGuard adapter address, asked by a caller who tries to need
// less approval than the policy asks for. The adapter fills in the changed
// fields only when the request leaves them out, so the caller can always
// replace that list; nothing it sends may lower the outcome.

import { readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { registryWithGrant } from './helpers/authority-registry-rows.js';

const mocks = vi.hoisted(() => ({ inserted: [] as any[] }));

vi.mock('@/lib/write-guard', () => ({
  getGuardedClient: () => ({
    from: (table: string) => {
      const chain: any = {
        insert: async (row: any) => { mocks.inserted.push({ table, row }); return { data: null, error: null }; },
        then: (done: any) => Promise.resolve({ data: registryWithGrant('org_1', 'agent_1')[table] ?? [], error: null }).then(done),
      };
      for (const method of ['select', 'eq', 'gte', 'order', 'limit']) chain[method] = () => chain;
      return chain;
    },
  }),
}));
vi.mock('@/lib/supabase', () => ({
  authenticateRequest: vi.fn(async () => ({ entity: { entity_id: 'agent_1', organization_id: 'org_1' } })),
  authEntityId: (auth: any) => auth?.entity?.entity_id || '',
}));
vi.mock('../lib/logger.js', () => ({
  logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const ADAPTERS = resolve(__dirname, '..', 'app/api/v1/adapters');

/** What each address needs besides the states, per adapter directory. */
const REQUIRED: Record<string, Record<string, unknown>> = {
  'fin/beneficiary-creation': { beneficiary_id: 'ben_1' },
  'fin/payment-release': { payment_instruction_id: 'pay_1', amount: 5_000_000, currency: 'USD' },
  'fin/vendor-bank-change': { vendor_id: 'vendor_1' },
  'gov/benefit-address-change': { recipient_id: 'rec_1' },
  'gov/benefit-bank-change': { recipient_id: 'rec_1' },
  'gov/caseworker-override': { case_id: 'case_1' },
  'gov/disbursement-release': { payment_instruction_id: 'pay_1', amount: 5_000_000, currency: 'USD' },
  'gov/eligibility-override': { case_id: 'case_1' },
  'gov/grant-disbursement': { grant_id: 'grant_1', amount: 5_000_000, currency: 'USD' },
  'gov/provider-enrollment-change': { provider_id: 'npi_1' },
  'gov/vendor-payment-destination-change': { vendor_id: 'vendor_1' },
};

const ATTEMPTS: Array<[string, Record<string, unknown>]> = [
  ['leaves the list out', {}],
  ['sends an empty list', { target_changed_fields: [] }],
  ['sends null', { target_changed_fields: null }],
  ['uses the older name with an empty list', { changed_fields: [] }],
  ['names a field the policy does not know', { target_changed_fields: ['account_number'] }],
  ['names a money-destination field', { target_changed_fields: ['bank_account'] }],
  ['asks for warn mode', { target_changed_fields: [], mode: 'warn' }],
  ['names another policy and role', { target_changed_fields: [], policy_id: 'policy_none', actor_role: 'administrator' }],
];

async function call(adapter: string, body: Record<string, unknown>): Promise<any> {
  const [area, name] = adapter.split('/');
  const { POST } = await import(`../app/api/v1/adapters/${area}/${name}/precheck/route.ts`);
  const response = await POST(new Request(`https://www.emiliaprotocol.ai/api/v1/adapters/${adapter}/precheck`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer ep_live_test' },
    body: JSON.stringify({ before_state: { status: 'before' }, after_state: { status: 'after' }, ...REQUIRED[adapter], ...body }),
  }));
  return { status: response.status, ...(await response.json()) };
}

beforeEach(() => { mocks.inserted.length = 0; });

describe('GovGuard and FinGuard adapters: the caller cannot lower what the policy asks for', () => {
  it('covers every adapter address there is', () => {
    const found = ['fin', 'gov'].flatMap((area) => readdirSync(resolve(ADAPTERS, area)).map((name) => `${area}/${name}`));
    expect(Object.keys(REQUIRED).sort()).toEqual(found.sort());
  });

  it.each(Object.keys(REQUIRED))('%s holds the action for a person in every attempt', async (adapter) => {
    for (const [label, body] of ATTEMPTS) {
      const result = await call(adapter, body);
      expect(result, label).toMatchObject({
        status: 201,
        decision: 'allow_with_signoff',
        signoff_required: true,
        required_assurance: 'A',
        receipt_status: 'pending_signoff',
      });
      if (REQUIRED[adapter].amount) expect(result.signoff_tier, label).toBe('dual');
    }
  });

  // An adapter takes the target from its own field (vendor_id, case_id, ...) and
  // signs it as target_resource_id, the "Target" line an approver reads.
  it.each(Object.keys(REQUIRED))('%s refuses a target that would not read as it is signed', async (adapter) => {
    const [targetField] = Object.keys(REQUIRED[adapter]);
    const result = await call(adapter, { [targetField]: 'acct-9931\u202Elive' });
    expect(result.status).toBe(400);
    expect(result.type).toContain('hostile_display_codepoints');
    expect(mocks.inserted).toEqual([]);
  });

  it('still lets a cosmetic benefit change pass', async () => {
    const result = await call('gov/benefit-address-change', {
      target_changed_fields: ['display_name'],
      before_state: { display_name: 'A. Lee', mailing_address: { city: 'Austin', zip: '78701' } },
      after_state: { display_name: 'Ana Lee', mailing_address: { zip: '78701', city: 'Austin' } },
    });
    expect(result).toMatchObject({ status: 201, decision: 'allow', signoff_required: false, receipt_status: 'issued' });
  });

  it.each([
    ['the states show another field changing', {
      before_state: { display_name: 'A', mailing_address: 'old' }, after_state: { display_name: 'B', mailing_address: 'new' },
    }],
    ['the states show a nested change', {
      before_state: { contact: { street: 'old' } }, after_state: { contact: { street: 'new' } },
    }],
    ['a field appears only in the new state', { before_state: { display_name: 'A' }, after_state: { display_name: 'A', iban: 'DE00' } }],
    ['the states have no named members', { before_state: 'old', after_state: 'new' }],
    ['the request carries a new mailing address', { mailing_address_hash: `sha256:${'a'.repeat(64)}` }],
    ['the request carries a destination account', { bank_account_hash: `sha256:${'b'.repeat(64)}` }],
  ])('holds a benefit change listed as cosmetic when %s', async (_label, body) => {
    const same = { before_state: { display_name: 'A' }, after_state: { display_name: 'B' } };
    const result = await call('gov/benefit-address-change', { ...same, target_changed_fields: ['display_name'], ...body });
    expect(result).toMatchObject({ status: 201, decision: 'allow_with_signoff', required_assurance: 'A' });
  });

  it('refuses two changed-field lists that disagree', async () => {
    const result = await call('gov/benefit-address-change', {
      target_changed_fields: ['display_name'], changed_fields: ['mailing_address'],
    });
    expect(result.status).toBe(400);
    expect(result.type).toContain('ambiguous_changed_fields');
    expect(mocks.inserted).toEqual([]);
  });
});
