import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { canonicalAmount, canonicalize, canonicalizeFinite, isCanonicalizable, withDecimalStrings } from '@/lib/canonical-json';
import {
  canonicalize as verifierCanonicalize,
  isCanonicalizable as verifierIsCanonicalizable,
} from '../packages/verify/index.js';

describe('canonical JSON', () => {
  it('sorts object keys recursively while preserving array order', () => {
    const left = {
      z: 1,
      nested: { b: 'two', a: 'one' },
      list: [{ y: 2, x: 1 }],
    };
    const right = {
      list: [{ x: 1, y: 2 }],
      nested: { a: 'one', b: 'two' },
      z: 1,
    };

    expect(canonicalize(left)).toBe(canonicalize(right));
    expect(canonicalize(left)).toBe(
      '{"list":[{"x":1,"y":2}],"nested":{"a":"one","b":"two"},"z":1}',
    );
  });

  it('matches the verifier on the cross-language consensus vector', () => {
    const value = {
      '@version': 'EP-RECEIPT-v1',
      action: { action_type: 'payment.release', amount_usd: 1.0, risk_score: -0.0 },
      context: { '\uFFFD': 'replacement_char', '🙂': 'slight_smile' },
      entity_id: 'ep_entity_poc_test',
      signoffs: [],
    };
    const expected = '{"@version":"EP-RECEIPT-v1","action":{"action_type":"payment.release","amount_usd":1,"risk_score":0},"context":{"🙂":"slight_smile","�":"replacement_char"},"entity_id":"ep_entity_poc_test","signoffs":[]}';

    expect(isCanonicalizable(value)).toBe(true);
    expect(verifierIsCanonicalizable(value)).toBe(true);
    expect(canonicalize(value)).toBe(expected);
    expect(canonicalize(value)).toBe(verifierCanonicalize(value));
  });

  it('rejects undefined and other values outside the shared profile', () => {
    for (const value of [
      undefined,
      { nested: undefined },
      [undefined],
      { fractional: 1.25 },
      { unsafe: Number.MAX_SAFE_INTEGER + 1 },
      { bigint: 1n },
    ]) {
      expect(isCanonicalizable(value)).toBe(false);
      expect(() => canonicalize(value)).toThrow(/canonicalization profile/);
    }
  });

  it('rejects unsigned JavaScript object state without invoking accessors', () => {
    let getterCalls = 0;
    const accessor = { visible: 'signed' } as Record<string, unknown>;
    Object.defineProperty(accessor, 'hidden', {
      enumerable: true,
      get() {
        getterCalls += 1;
        return 'not-signed';
      },
    });
    const nonEnumerable = { visible: 'signed' } as Record<string, unknown>;
    Object.defineProperty(nonEnumerable, 'hidden', { enumerable: false, value: 'not-signed' });
    const symbolMember = { visible: 'signed', [Symbol('hidden')]: 'not-signed' };
    const sparse = new Array(2);
    sparse[1] = 'signed';
    const extended = ['signed'] as unknown[] & Record<string, unknown>;
    extended.extra = 'not-signed';
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;

    for (const value of [
      accessor,
      nonEnumerable,
      symbolMember,
      sparse,
      extended,
      cyclic,
      new Date('2026-08-01T00:00:00Z'),
      new Map([['visible', 'signed']]),
    ]) {
      expect(isCanonicalizable(value)).toBe(false);
      expect(() => canonicalize(value)).toThrow(/canonicalization profile/);
    }
    expect(getterCalls).toBe(0);
  });
});

describe('canonicalAmount', () => {
  it('leaves a whole number a number', () => {
    for (const amount of [0, 5, 82000, -5, Number.MAX_SAFE_INTEGER]) expect(canonicalAmount(amount)).toBe(amount);
    expect(canonicalAmount(JSON.parse('82000.00'))).toBe(82000);
  });

  it('gives any other amount of up to 15 digits and 6 decimals exactly as it was written', async () => {
    const written = fc.integer({ min: 1, max: 6 }).chain((decimals) => fc.record({
      sign: fc.constantFrom('', '-'),
      whole: fc.integer({ min: 0, max: 10 ** (15 - decimals) - 1 }),
      // The last decimal is not zero: 129.90 and 129.9 are one JSON number.
      rest: fc.integer({ min: 0, max: 10 ** (decimals - 1) - 1 }).map((n) => String(n).padStart(decimals, '0').slice(1)),
      last: fc.integer({ min: 1, max: 9 }),
    }));
    await fc.assert(fc.property(written, ({ sign, whole, rest, last }) => {
      const amount = `${sign}${whole}.${rest}${last}`;
      expect(canonicalAmount(JSON.parse(amount))).toBe(amount);
    }), { numRuns: 5_000 });
  });

  it('leaves every other amount unchanged, for canonicalize() to refuse', () => {
    expect(JSON.parse('9007199254740993')).toBe(9007199254740992);
    for (const amount of [2 ** 53, 1e21, 0.1 + 0.2, 1234567890.123456, 0.0000001, 0.1234567, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(isCanonicalizable(canonicalAmount(amount))).toBe(false);
    }
  });
});

describe('withDecimalStrings', () => {
  it('gives every number at every depth the form of an amount, and changes nothing else', () => {
    const value = { b: [2.5, 1, [0.1, '0.1']], a: { x: -0.25, y: null, z: true }, n: 85 };
    const kept = structuredClone(value);
    expect(withDecimalStrings(value)).toEqual({ b: ['2.5', 1, ['0.1', '0.1']], a: { x: '-0.25', y: null, z: true }, n: 85 });
    expect(value).toEqual(kept);
    expect([129.99, 'text', null, false, 7].map(withDecimalStrings)).toEqual(['129.99', 'text', null, false, 7]);
  });

  it('gives back the same bytes for any JSON without decimals', async () => {
    await fc.assert(fc.property(fc.jsonValue({ depthSize: 'small' }), (value) => {
      const whole = JSON.parse(JSON.stringify(value), (_name, member) => (typeof member === 'number' ? Math.trunc(member % 1e15) : member));
      expect(canonicalize(withDecimalStrings(whole))).toBe(canonicalize(whole));
    }), { numRuns: 1_000 });
  });

  it('keeps a member named __proto__ as a member', () => {
    const value = JSON.parse('{"__proto__": {"limit": 0.5}, "constructor": 1.5}');
    expect(canonicalizeFinite(withDecimalStrings(value))).toBe('{"__proto__":{"limit":"0.5"},"constructor":"1.5"}');
  });
});
