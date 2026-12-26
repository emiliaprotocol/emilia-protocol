// SPDX-License-Identifier: Apache-2.0
import { beforeAll, expect, it } from 'vitest';
import { answerFor, at, context, now, order, signer } from '../examples/po-destination/fixture.js';
import { entryPrint, orderFacts, signEntry, signTakeBack } from '../lib/clearing/entry.js';
import { checkDestination } from '../lib/clearing/check-destination.js';
import { decide, printsFor, type CheckAnswer } from '../lib/clearing/verdict.js';

let answer: CheckAnswer;
const print = 'C-esz1ynQQDEGZSQp0ihTPBqVW5IL_KW-X5Ayfrtf90';
beforeAll(async () => { answer = answerFor(await signEntry(signer, order, { days: 1, now: at })); });

it('matches the published fingerprint and asks for only that signature', async () => {
  expect(await printsFor(context.buyer, order)).toEqual([print]);
  expect(await checkDestination(context, answer, order, now)).toBe('clears');
  expect(await checkDestination(context, answer, order, () => at() + 86400000)).toBe('ran_out');
});

it.each([
  ['street', '90 College Road'], ['unit', 'Dock 2'], ['unit', ''], ['recipient', 'Returns'],
  ['city', 'Boston'], ['region', 'NY'], ['country', 'CA'], ['supplier', 'other.example'], ['revision', '3'],
])('binds %s even when the current context also changes', async (field, value) => {
  const destination = { ...order.destination, [field]: value };
  const updated = { ...context, supplier: destination.supplier, currentRevision: destination.revision };
  expect(await checkDestination(updated, answer, { ...order, destination }, now)).toBe('does_not_clear');
});

it.each([{ postcode: '02138-1235' }, { number: 'PO-1042' }, { total: { amount: '18400.01', currency: 'USD' } },
  { total: { amount: '18400.00', currency: 'CAD' } }])('rejects a changed order %j', async (change) => {
  const other = { ...order, ...change };
  expect(await checkDestination({ ...context, number: other.number }, answer, other, now)).toBe('does_not_clear');
});

it('requires a current buyer record, expected supplier and independent keys', async () => {
  expect(await checkDestination({ ...context, buyer: 'other.example' }, answer, order, now)).toBe('unverified_buyer');
  expect(await checkDestination({ ...context, keys: [] }, answer, order, now)).toBe('unverified_buyer');
  expect(await checkDestination({ ...context, keys: ['unrelated'] }, answer, order, now)).not.toBe('clears');
  expect(await checkDestination({ ...context, currentRevision: null }, answer, order, now)).toBe('revision_unavailable');
  expect(await checkDestination({ ...context, currentRevision: '3' }, answer, order, now)).toBe('wrong_order_or_revision');
  expect(await checkDestination({ ...context, supplier: 'other.example' }, answer, order, now)).toBe('wrong_order_or_revision');
});

it('honors a signed withdrawal', async () => {
  const signed = await signTakeBack(signer, 'order', print, () => at() + 1000);
  expect(await checkDestination(context, { ...answer, take_backs: [signed] }, order, now)).toBe('taken_back');
});

it.each(['', '02138'])('keeps legacy order %s separate in both directions', async (zip) => {
  const old = orderFacts(order.number, order.total, zip);
  if ('wrong' in old) throw new Error('Invalid fixture');
  const legacy = answerFor(await signEntry(signer, old, { days: 1, now: at }));
  expect((await decide(legacy, old, now)).says).toBe('clears');
  expect((await decide(answer, old, now)).says).not.toBe('clears');
  expect(await checkDestination(context, legacy, order, now)).toBe('does_not_clear');
  // @ts-expect-error An incoming JSON order might omit the whole destination.
  expect(await checkDestination(context, legacy, old, now)).toBe('invalid_order');
});

it.each([{ unit: undefined }, { street: '' }, { street: '10 College Road\n' }, { redirect: 'elsewhere' }])('rejects malformed fields %j', async (change) => {
  const bad = { ...order, destination: { ...order.destination, ...change } } as typeof order;
  expect(await checkDestination(context, answer, bad, now)).toBe('invalid_order');
  expect(() => entryPrint(context.buyer, bad)).toThrow();
});
