// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest';

import { delegationLimitRefusal } from '../lib/delegation-limit.js';

describe('the value limit of a delegation', () => {
  it.each([
    ['no limit and no value', null, undefined],
    ['no limit and any value', null, 9000],
    ['a value below the limit', 1000, 999.99],
    ['a value at the limit', 1000, 1000],
    ['nothing under a limit of 0', 0, 0],
    ['a limit the database returns as text', '1000.50', 1000],
  ])('covers %s', (_, max_value_usd, value) => {
    expect(delegationLimitRefusal({ max_value_usd }, value)).toBeNull();
  });

  it.each([
    ['a value above the limit', 1000, 1000.01, /exceeds the delegation limit of 1000 USD/],
    ['any value above a limit of 0', 0, 0.01, /exceeds the delegation limit of 0 USD/],
    ['a request that states no value', 1000, undefined, /states no value/],
    ['a value of null', 1000, null, /states no value/],
    ['a value given as text', 1000, '5', /states no value/],
    ['a negative value', 1000, -1, /states no value/],
    ['a value that is no number', 1000, Number.NaN, /states no value/],
  ])('refuses %s', (_, max_value_usd, value, reason) => {
    expect(delegationLimitRefusal({ max_value_usd }, value)).toMatch(reason);
  });

  // A limit that cannot be read covers nothing.
  it.each([['not-a-number'], [''], [' '], [-1], [Number.NaN], [Number.POSITIVE_INFINITY], [{}], [true]])(
    'refuses every value while the stored limit is %j', (max_value_usd) => {
      expect(delegationLimitRefusal({ max_value_usd }, 1)).toBe('The value limit of the delegation cannot be read');
    });
});
