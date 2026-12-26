// SPDX-License-Identifier: Apache-2.0
import { cleanText, isJob, isMoney, isZero, only, plain, type Money } from '../exchange/details.js';
import { normalizeDomain } from '../standing/domain-name.js';

export interface DestinationOrder {
  kind: 'order';
  number: string;
  total: Money;
  postcode: string;
  destination: {
    revision: string;
    supplier: string;
    recipient: string;
    street: string;
    unit: string;
    city: string;
    region: string;
    country: string;
  };
}

const fields = ['revision', 'supplier', 'recipient', 'street', 'unit', 'city', 'region', 'country'];
const line = (s: unknown) => cleanText(s, 160) && s === s.normalize('NFC');

/** Both parties use the same ordered fields. Keep leading zeros and the full postal code. */
export function destinationText(company: string, order: DestinationOrder): string {
  const d = order.destination;
  if (!plain(order) || !only(order, ['kind', 'number', 'total', 'postcode', 'destination'])
    || order.kind !== 'order' || !isJob(order.number) || !isMoney(order.total) || isZero(order.total)
    || !cleanText(order.postcode, 24) || !line(order.postcode)
    || !plain(d) || !only(d, fields) || !isJob(d.revision)
    || !cleanText(d.supplier, 253) || normalizeDomain(d.supplier) !== d.supplier
    || !line(d.recipient) || !line(d.street) || (d.unit !== '' && !line(d.unit))
    || !line(d.city) || !line(d.region) || !cleanText(d.country, 2) || !/^[A-Z]{2}$/.test(d.country)) {
    throw new Error('Incomplete or invalid destination order');
  }
  return JSON.stringify(['emilia-order-destination-v1', company, order.number, d.revision, d.supplier,
    order.total.amount, order.total.currency, d.recipient, d.street, d.unit, d.city, d.region, order.postcode, d.country]);
}
