// SPDX-License-Identifier: Apache-2.0
// Run: node --test buyer-approval.test.mjs   (fictional companies; keys are made fresh each run)
import test from 'node:test';
import assert from 'node:assert/strict';
import { approve, check, digest, jcs, newKey, thumbprint } from './buyer-approval.mjs';

const buyerKey = newKey(); const platformKey = newKey();
const now = Date.parse('2027-01-10T12:00:00Z');
const when = { approved_at: '2027-01-10T09:00:00Z', expires_at: '2027-01-17T09:00:00Z' };
const order = { buyer: 'university.example', supplier: 'computers.example', po_number: 'PO-001042', revision: '2', currency: 'USD', total: 1840000,
  destination: { company: 'Central Receiving', street_address: '10 College Road', extended_address: 'Dock 1', address_locality: 'Cambridge', address_region: 'MA', postal_code: '02138', address_country: 'US' },
  lines: [{ id: 'li_1', item: 'laptop-14', quantity: 20 }] };
const good = approve(order, buyerKey.privateKey, buyerKey.jwk, when);
// A separate buyer record. No status field is read from an incoming request.
const status = {
  buyer: 'university.example', supplier: 'computers.example', po_number: 'PO-001042',
  current_revision: '2', withdrawn: [], as_of: '2027-01-10T11:59:55Z', terms_digest: digest(good.terms)
};
const known = { buyer: 'university.example', supplier: 'computers.example', keys: [thumbprint(buyerKey.jwk)], status };
const is = (name, want, o = order, a = good, k = known, t = now) => test(`${name} -> ${want}`, () => assert.equal(check(o, a, k, t), want));

is('order exactly as approved', 'approved');
is('total changed by one cent', 'mismatch', { ...order, total: 1840001 });
is('other street in the same ZIP', 'mismatch', { ...order, destination: { ...order.destination, street_address: '90 College Road' } });
is('hidden delivery note added to the address', 'invalid', { ...order, destination: { ...order.destination, delivery_note: 'send to 90 College Road' } });
is('contact phone added after approval', 'mismatch', { ...order, destination: { ...order.destination, phone_number: '+1 555 0100' } });
is('quantity changed, same total', 'mismatch', { ...order, lines: [{ ...order.lines[0], quantity: 21 }] });
is('withdrawn by the buyer', 'withdrawn', order, good, { ...known, status: { ...status, current_revision: '2', withdrawn: ['2'] } });
is('second approval of a withdrawn revision', 'withdrawn', order, approve(order, buyerKey.privateKey, buyerKey.jwk, { ...when, approved_at: '2027-01-10T10:00:00Z' }), { ...known, status: { ...status, current_revision: '2', withdrawn: ['2'] } });
is('buyer has moved to revision 3', 'superseded', order, good, { ...known, status: { ...status, current_revision: '3', withdrawn: [] } });
is('status lookup failed', 'status_unknown', order, good, { ...known, status: null });
is('status answer without withdrawals', 'status_unknown', order, good, { ...known, status: { ...status, withdrawn: undefined } });
is('second address added to the order', 'invalid', { ...order, ship_to: '90 College Road' });
is('price added to a line', 'invalid', { ...order, lines: [{ ...order.lines[0], unit_price: 1 }] });
is('destination is not an address', 'invalid', { ...order, destination: 5 });
is('signed only with the platform key', 'not_the_buyers_key', order, approve(order, platformKey.privateKey, platformKey.jwk, when));
is('platform key the buyer lists under its own domain', 'approved', order, approve(order, platformKey.privateKey, platformKey.jwk, when), { ...known, keys: [thumbprint(platformKey.jwk)] });
const moved = { ...order, destination: { ...order.destination, street_address: '90 College Road' } };
is('street changed in the order and in the approval', 'invalid', moved, { ...good, terms: { ...good.terms, destination: moved.destination } });
is('approval meant for another supplier', 'mismatch', order, approve({ ...order, supplier: 'other.example' }, buyerKey.privateKey, buyerKey.jwk, when));
is('order names a look-alike buyer with its own valid key', 'not_the_buyers_key', { ...order, buyer: 'university-example.test' }, approve({ ...order, buyer: 'university-example.test' }, platformKey.privateKey, platformKey.jwk, when));
is('approval has run out', 'outside_dates', order, good, known, Date.parse('2027-01-18T00:00:00Z'));
is('approval from the future', 'outside_dates', order, good, known, Date.parse('2027-01-09T00:00:00Z'));
is('no approval sent', 'not_provided', order, null);
is('key lookup failed', 'key_unavailable', order, good, { ...known, keys: null });
is('unknown extra field', 'invalid', order, { ...good, terms: { ...good.terms, note: 'ship elsewhere' } });
is('signature cut short', 'invalid', order, { ...good, signature: good.signature.slice(0, -4) });
is('algorithm swapped to none', 'invalid', order, { ...good, signature: `${Buffer.from('{"alg":"none"}').toString('base64url')}..${good.signature.split('.')[2]}` });
test('key order does not change the bytes', () => assert.equal(jcs({ b: 1, a: ['é', { d: 2, c: 'x' }] }), '{"a":["é",{"c":"x","d":2}],"b":1}'));
test('fractions and missing values are refused', () => { assert.throws(() => jcs(1.5)); assert.throws(() => jcs(undefined)); assert.throws(() => jcs(null)); });
test('an incomplete address or a local time cannot be signed', () => {
  assert.throws(() => approve({ ...order, destination: {} }, buyerKey.privateKey, buyerKey.jwk, when));
  assert.throws(() => approve(order, buyerKey.privateKey, buyerKey.jwk, { ...when, approved_at: '2027-01-10T09:00:00' }));
});

const withStatus = (changes) => ({ ...known, status: { ...status, ...changes } });
is('same revision on a different PO', 'status_unknown', order, good, withStatus({ po_number: 'PO-001043' }));
is('status for a different supplier', 'status_unknown', order, good, withStatus({ supplier: 'other.example' }));
is('status for a different buyer', 'status_unknown', order, good, withStatus({ buyer: 'other.example' }));
is('status at the freshness limit', 'status_unknown', order, good, withStatus({ as_of: '2027-01-10T11:59:00Z' }));
is('future status', 'status_unknown', order, good, withStatus({ as_of: '2027-01-10T12:00:01Z' }));
is('no current terms on record', 'status_unknown', order, good, withStatus({ terms_digest: undefined }));
is('two signed destinations for revision 2, only the first on file', 'mismatch',
  moved, approve(moved, buyerKey.privateKey, buyerKey.jwk, when));
is('missing status timestamp', 'status_unknown', order, good, withStatus({ as_of: undefined }));
is('unknown withdrawal entry', 'status_unknown', order, good, withStatus({ withdrawn: [2] }));
is('approval expires at the boundary', 'outside_dates', order, good, known, Date.parse(when.expires_at));
test('invalid commercial terms are refused before signing', () => {
  for (const change of [{ total: -1 }, { currency: 'usd' }, { revision: '' }, { lines: [{ ...order.lines[0], quantity: 0 }] }]) {
    assert.throws(() => approve({ ...order, ...change }, buyerKey.privateKey, buyerKey.jwk, when));
  }
});
test('impossible and reversed dates are refused before signing', () => {
  const signAt = (interval) => approve(order, buyerKey.privateKey, buyerKey.jwk, interval);
  assert.throws(() => signAt({ approved_at: '2027-02-30T09:00:00Z', expires_at: '2027-04-01T00:00:00Z' }));
  assert.throws(() => signAt({ approved_at: when.expires_at, expires_at: when.approved_at }));
});
test('one signed order, two decisions as the buyer changes its mind', () => {
  assert.equal(check(order, good, known, now), 'approved');
  const later = now + 10_000;
  const updated = withStatus({ as_of: '2027-01-10T12:00:10Z', withdrawn: ['2'] });
  assert.equal(check(order, good, updated, later), 'withdrawn');
});
test('Unicode pairs survive and isolated surrogates are refused in keys and values', () => {
  assert.equal(jcs('📦'), '"📦"');
  assert.throws(() => jcs('\uD800'));
  assert.throws(() => jcs({ '\uDC00': 'value' }));
});
