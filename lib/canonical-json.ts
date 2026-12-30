// SPDX-License-Identifier: Apache-2.0

import {
  canonicalizeFiniteJson,
  canonicalizeStrictJson,
  isStrictCanonicalJson,
} from './strict-json.js';

/**
 * Values admitted by the EP canonicalization profile.
 */
export type CanonicalValue =
  | null
  | string
  | boolean
  | number
  | CanonicalValue[]
  | { [key: string]: CanonicalValue };

/**
 * Report whether a value is inside the EP I-JSON canonicalization profile.
 * Signed material is limited to strings, booleans, null, arrays, objects, and
 * safe integers so JS/Python/Go cannot serialize the same value differently.
 */
export function isCanonicalizable(value: unknown): value is CanonicalValue {
  return isStrictCanonicalJson(value);
}

/**
 * Recursive canonical JSON used for hashes that bind security-sensitive
 * protocol state. Undefined and other out-of-profile values are refused before
 * rendering; otherwise an omitted/empty member could create bytes that the
 * Python and Go implementations cannot reproduce.
 */
export function canonicalize(value: unknown): string {
  try {
    return canonicalizeStrictJson(value);
  } catch (cause) {
    throw new TypeError('value is outside the EP canonicalization profile', { cause });
  }
}

/**
 * An amount in the form that canonicalize() admits and every implementation
 * hashes alike: a whole number as it is, any other as a decimal string, such as
 * "129.99". Up to 15 digits, the string is the amount that the sender wrote;
 * beyond that, two amounts can share one JSON number. An amount with more
 * digits, or more than six decimals, comes back unchanged, and canonicalize()
 * refuses it.
 */
export function canonicalAmount(amount: number): number | string {
  const text = String(amount);
  return /^-?\d+\.\d{1,6}$/.test(text) && text.replace(/\D/g, '').length <= 15 ? text : amount;
}

/**
 * A JSON value with every number in it in the form of canonicalAmount(), for
 * material that is signed as a whole, such as the rules of a policy. What holds
 * no other than whole numbers comes back equal.
 */
export function withDecimalStrings(value: any): any {
  if (typeof value === 'number') return canonicalAmount(value);
  if (Array.isArray(value)) return value.map(withDecimalStrings);
  if (value === null || typeof value !== 'object') return value;
  // fromEntries() keeps a member named __proto__ as a member.
  return Object.fromEntries(Object.entries(value).map(([name, member]) => [name, withDecimalStrings(member)]));
}

/**
 * Recursive canonical JSON for closed records that intentionally carry finite
 * decimal measurements (for example, policy thresholds). Structural ghost
 * state is still refused; only the safe-integer restriction is relaxed.
 */
export function canonicalizeFinite(value: unknown): string {
  try {
    return canonicalizeFiniteJson(value);
  } catch (cause) {
    throw new TypeError('value is outside the finite EP canonicalization profile', { cause });
  }
}
