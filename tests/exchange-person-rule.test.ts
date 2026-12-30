// SPDX-License-Identifier: Apache-2.0
/**
 * When a named person has to approve what another company's agent asks for. The
 * whole path, with a database and a passkey, is in
 * ./company-exchange-postgres.integration.test.ts.
 */
import { describe, expect, it } from 'vitest';
import { newCompanyKey, signCommitment } from '../lib/exchange/commitment.js';
import { ALWAYS_A_PERSON, countingRule, EXCHANGE_ACTIONS, needsPerson, type PersonRule } from '../lib/exchange/instruction.js';

const usd = (amount: string) => ({ amount, currency: 'USD' });
const RULES: PersonRule[] = ['always', 'never', { over: usd('5000') }, { over: usd('999999999999') }];
const TOTALS = [null, usd('0'), usd('0.00'), usd('1'), usd('1000000')];
const others = Object.keys(EXCHANGE_ACTIONS).filter((action) => !ALWAYS_A_PERSON.includes(action));
const SPENDING = ['order.place', 'quote.accept'];

describe('when a person has to approve', () => {
  it('is always, for a change of an order or of the bank account a company is paid into', () => {
    expect(ALWAYS_A_PERSON).toEqual(['order.change', 'supplier.bank_account.change']);
    for (const action of ALWAYS_A_PERSON) {
      for (const rule of RULES) {
        expect(countingRule(action, rule)).toBe('always');
        for (const total of TOTALS) expect(needsPerson(rule, { action, total, details: { deliver_to: '1 Main Street' } })).toBe(true);
      }
    }
  });

  it('is always for what an agent cannot say when the company signs the request itself, and only for that', async () => {
    const pair = await newCompanyKey();
    const signedByAgent = async (action: string) => {
      try {
        await signCommitment({
          ...pair, from: 'northwind.com', to: 'acme.com', action, job: 'N-1', fields: { note: { type: 'text', label: 'Note' } }, details: { note: 'x' },
          ...(['order.change', 'order.cancel'].includes(action) ? { of: 'PO-7' } : {}), ...([...SPENDING, 'order.change'].includes(action) ? { total: usd('1') } : {}),
          by: { person: 'Dana Reyes', agent: 'Buying agent' }, holdDays: 7,
        });
        return 'signed';
      } catch (error) { return (error as Error).message; }
    };
    for (const action of ALWAYS_A_PERSON) expect(await signedByAgent(action), action).toBe('This cannot be signed. Look at: by');
    for (const action of others) expect(await signedByAgent(action), action).toBe('signed');
  });

  it('stays the choice of the two companies for everything else', () => {
    expect(others).toContain('order.place');
    for (const action of others) {
      for (const rule of RULES) expect(countingRule(action, rule)).toEqual(rule);
      const at = (rule: PersonRule, total: ReturnType<typeof usd> | null, details = {}) => needsPerson(rule, { action, total, details });
      expect(at('always', usd('1'))).toBe(true);
      expect(at('never', null)).toBe(false);
      expect(at({ over: usd('5000') }, usd('5000'))).toBe(false);
      expect(at({ over: usd('5000') }, usd('5000.01'))).toBe(true);
      expect(at({ over: usd('5000') }, null)).toBe(true);
      expect(at({ over: usd('5000') }, usd('1'), { deposit: usd('6000') })).toBe(true);
    }
  });

  it('needs to know what an order or a quote costs, and 0 does not say it', () => {
    expect(others).toEqual(expect.arrayContaining(SPENDING));
    for (const action of others) {
      for (const total of [usd('0'), usd('0.00')]) {
        expect(needsPerson({ over: usd('5000') }, { action, total, details: {} }), action).toBe(SPENDING.includes(action));
        expect(needsPerson('never', { action, total, details: {} })).toBe(false);
      }
    }
  });
});
