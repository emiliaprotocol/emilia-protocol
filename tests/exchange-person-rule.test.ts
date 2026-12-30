// SPDX-License-Identifier: Apache-2.0
/**
 * When a named person has to approve what another company's agent asks for. The
 * whole path, with a database and a passkey, is in
 * ./company-exchange-postgres.integration.test.ts.
 */
import { describe, expect, it } from 'vitest';
import { ALWAYS_A_PERSON, countingRule, EXCHANGE_ACTIONS, needsPerson, type PersonRule } from '../lib/exchange/instruction.js';

const usd = (amount: string) => ({ amount, currency: 'USD' });
const RULES: PersonRule[] = ['always', 'never', { over: usd('5000') }, { over: usd('999999999999') }];
const TOTALS = [null, usd('0'), usd('0.00'), usd('1'), usd('1000000')];
const others = Object.keys(EXCHANGE_ACTIONS).filter((action) => !ALWAYS_A_PERSON.includes(action));

describe('when a person has to approve', () => {
  it('is always, for a change of the bank account a company is paid into', () => {
    expect(ALWAYS_A_PERSON).toEqual(['supplier.bank_account.change']);
    for (const action of ALWAYS_A_PERSON) {
      expect(EXCHANGE_ACTIONS).toHaveProperty([action]);
      for (const rule of RULES) {
        expect(countingRule(action, rule)).toBe('always');
        for (const total of TOTALS) expect(needsPerson(rule, { action, total, details: { bank_account: 'DE89' } })).toBe(true);
      }
    }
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
});
