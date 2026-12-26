// SPDX-License-Identifier: Apache-2.0
import vectors from '../../tests/fixtures/clearing-vectors.json';
import type { DestinationOrder } from '../../lib/clearing/destination.js';
import type { CheckAnswer } from '../../lib/clearing/verdict.js';

// These public fixture keys are only for offline tests.
const { company, keys: { people } } = vectors;
export const signer = { company, key: people.public, secret: people.test_private_seed };
export const at = () => Date.parse('2027-01-10T09:00:00Z');
export const now = () => at() + 2000;
export const context = { buyer: company, supplier: 'computers.example', number: 'PO-001042', currentRevision: '2', keys: [people.dns_value] };
export const order: DestinationOrder = {
  kind: 'order', number: context.number, total: { amount: '18400.00', currency: 'USD' }, postcode: '02138-1234',
  destination: { revision: '2', supplier: context.supplier, recipient: 'Central Receiving', street: '10 College Road',
    unit: 'Dock 1', city: 'Cambridge', region: 'MA', country: 'US' },
};

export function answerFor(signed: string): CheckAnswer {
  return { company, keys: context.keys, rule: null, since: null, has: { order: true, account: false },
    address_since: null, address_name: null, looks_like: [], take_backs: [],
    entries: [{ signed, taken_back: null, put_in: new Date(at()).toISOString(), key_since: null }] };
}
