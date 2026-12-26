// SPDX-License-Identifier: Apache-2.0
// Buyer approval on a purchase order revision: sign and check, offline, Node standard library only.
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';

const b64 = (x) => Buffer.from(x).toString('base64url');
const FIELDS = ['type', 'buyer', 'supplier', 'po_number', 'revision', 'currency', 'total', 'destination', 'lines_digest', 'approved_at', 'expires_at'];
// UCP postal_address fields. An order with any other destination field is refused, so nothing unsigned can hide there.
const ADDRESS = ['company', 'first_name', 'last_name', 'street_address', 'extended_address', 'address_locality', 'address_region', 'postal_code', 'address_country', 'phone_number'];

const ORDER = ['buyer', 'supplier', 'po_number', 'revision', 'currency', 'total', 'destination', 'lines'];
const LINE = ['id', 'item', 'quantity'];
const plain = (v) => v !== null && typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype;
const exactly = (v, keys) => plain(v) && Object.keys(v).length === keys.length && keys.every((key) => Object.hasOwn(v, key));
const UTC = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;

const text = (value) => typeof value === 'string' && value.trim().length > 0;
function instant(value) {
  if (typeof value !== 'string' || !UTC.test(value)) return NaN;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString() === value.replace('Z', '.000Z') ? time : NaN;
}

/** RFC 8785 for the values used here: strings, safe integers, arrays and plain objects. Anything else is refused. */
export function jcs(v) {
  if (typeof v === 'string') {
    // Unicode mode treats a valid surrogate pair as one code point.
    if (/[\uD800-\uDFFF]/u.test(v)) throw new Error('bad string');
    return JSON.stringify(v);
  }
  if (Number.isSafeInteger(v)) return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  if (plain(v)) return `{${Object.keys(v).sort().map((k) => `${jcs(k)}:${jcs(v[k])}`).join(',')}}`;
  throw new Error('unsupported value');
}
export const digest = (v) => `sha256:${createHash('sha256').update(jcs(v)).digest('base64url')}`;
/** RFC 7638 thumbprint of an EC key. The buyer's domain publishes this value. */
export const thumbprint = ({ crv, kty, x, y }) => createHash('sha256').update(jcs({ crv, kty, x, y })).digest('base64url');

/**
 * The exact terms that were approved. The order is a simplified shape, not the UCP Order: one destination, and lines with id, item and quantity.
 * Any other field is refused, so an unsigned address, price or note cannot pass unnoticed. Amounts are integers in minor units, as in UCP totals.
 */
export function termsOf(order) {
  if (!exactly(order, ORDER)) throw new Error('unsupported order field');
  if (!Array.isArray(order.lines) || !order.lines.length || !order.lines.every((l) => exactly(l, LINE))) throw new Error('unsupported line field');
  if (![order.buyer, order.supplier, order.po_number, order.revision].every(text)
    || typeof order.currency !== 'string' || !/^[A-Z]{3}$/.test(order.currency)
    || !Number.isSafeInteger(order.total) || order.total < 0) throw new Error('invalid order terms');
  for (const line of order.lines) {
    if (!text(line.id) || !text(line.item) || !Number.isSafeInteger(line.quantity) || line.quantity < 1) throw new Error('invalid line');
  }
  if (new Set(order.lines.map((l) => l.id)).size !== order.lines.length) throw new Error('repeated line id');
  if (!plain(order.destination)) throw new Error('no destination');
  for (const [k, v] of Object.entries(order.destination)) if (!ADDRESS.includes(k) || typeof v !== 'string') throw new Error(`unsupported destination field: ${k}`);
  if (!['street_address', 'address_locality', 'address_country'].every((k) => text(order.destination[k]))) throw new Error('incomplete destination');
  const destination = Object.fromEntries(ADDRESS.map((k) => [k, order.destination[k] ?? '']));
  return { type: 'ucp-buyer-approval-v0', buyer: order.buyer, supplier: order.supplier, po_number: order.po_number, revision: order.revision,
    currency: order.currency, total: order.total, destination,
    lines_digest: digest(order.lines) };
}

export function approve(order, privateKey, jwk, { approved_at, expires_at }) {
  if (!(instant(approved_at) < instant(expires_at))) throw new Error('expected an increasing UTC interval');
  const terms = { ...termsOf(order), approved_at, expires_at };
  const head = b64(jcs({ alg: 'ES256', kid: thumbprint(jwk) }));
  const mark = sign('sha256', Buffer.from(`${head}.${b64(jcs(terms))}`), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return { terms, signature: `${head}..${b64(mark)}`, jwk };
}

// The caller authenticates the status source independently. The clock limit is illustrative.
const MAX_STATUS_AGE_MS = 60_000;
function checkStatus(status, terms, now) {
  if (!plain(status) || status.buyer !== terms.buyer || status.supplier !== terms.supplier
    || status.po_number !== terms.po_number || !text(status.current_revision)
    || !Array.isArray(status.withdrawn) || !status.withdrawn.every(text)) return 'status_unknown';
  const observed = instant(status.as_of);
  if (!(observed >= instant(terms.approved_at) && observed <= now && now - observed < MAX_STATUS_AGE_MS)) return 'status_unknown';
  if (status.withdrawn.includes(terms.revision)) return 'withdrawn';
  if (status.current_revision !== terms.revision) return 'superseded';
  if (!text(status.terms_digest)) return 'status_unknown';
  return status.terms_digest === digest(terms) ? 'approved' : 'mismatch';
}

/**
 * `known` comes from the supplier's own customer record and the buyer's domain, never from the incoming order:
 *   buyer, supplier, keys (thumbprints under the buyer's domain; null = lookup failed),
 *   status (a fresh buyer record for the PO, including the digest of its approved terms).
 */
export function check(order, approval, known, now) {
  if (!approval) return 'not_provided';
  if (!Array.isArray(known?.keys) || !known.keys.every(text)) return 'key_unavailable';
  try {
    const { terms, signature, jwk } = approval;
    if (!exactly(terms, FIELDS)) return 'invalid';
    const [head, gap, mark, more] = signature.split('.');
    if (gap !== '' || !mark || more !== undefined) return 'invalid';
    const header = JSON.parse(Buffer.from(head, 'base64url').toString());
    if (!exactly(header, ['alg', 'kid'])) return 'invalid';
    const { alg, kid } = header;
    if (alg !== 'ES256' || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || kid !== thumbprint(jwk)) return 'invalid';
    if (!known.keys.includes(kid)) return 'not_the_buyers_key';
    const key = createPublicKey({ key: jwk, format: 'jwk' });
    if (!verify('sha256', Buffer.from(`${head}.${b64(jcs(terms))}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(mark, 'base64url'))) return 'invalid';
    if (terms.buyer !== known.buyer || terms.supplier !== known.supplier) return 'mismatch';
    const { approved_at, expires_at, ...approved } = terms;
    if (jcs(approved) !== jcs(termsOf(order))) return 'mismatch';
    const from = instant(approved_at);
    const until = instant(expires_at);
    if (!(from < until) || !Number.isSafeInteger(now)) return 'invalid';
    if (!(from <= now && now < until)) return 'outside_dates';
    return checkStatus(known.status, terms, now);
  } catch { return 'invalid'; }
}

export function newKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { kty, crv, x, y } = publicKey.export({ format: 'jwk' });
  return { privateKey, jwk: { kty, crv, x, y } };
}
