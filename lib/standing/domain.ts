// SPDX-License-Identifier: Apache-2.0
/**
 * Proof that whoever is opening an account controls the company's web domain.
 *
 * The caller makes a secret, publishes its hash as a DNS TXT record, then sends
 * us the secret. Seeing the record is not enough to use it, and one proof opens
 * one account. A second record names the company's directory, and is read again
 * at every question. So a stolen account key cannot bring in another directory,
 * and a name that has changed hands stops vouching for the earlier owner. This
 * does not show that a company is honest, or that it is the one you have in mind.
 */
import crypto from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { KEY_PREFIX } from '../exchange/commitment.js';
import { normalizeDomain, recordHost } from './domain-name.js';

export { normalizeDomain };

const PREFIX = 'emilia-domain-proof=';

export const proofRecordValue = (proofHash: string): string => `${PREFIX}${proofHash}`;

export function domainProof(domain: string, secret: string): { host: string; value: string; proofHash: string } {
  const proofHash = crypto.createHash('sha256').update(`emilia-domain-v1\n${domain}\n${secret}`, 'utf8').digest('hex');
  return { host: recordHost(domain), value: proofRecordValue(proofHash), proofHash };
}
/** The record that says which directory speaks for the company. */
export const directoryRecord = (domain: string, provider: string, directory: string) =>
  ({ type: 'TXT', host: recordHost(domain), value: `emilia-directory=${provider}:${directory}` });

/**
 * The record with which the company's domain stands behind one new passkey. It
 * names whose it is, so that whoever adds the record can ask that person first.
 * The hash is of the passkey itself. A record for the link would confirm whatever
 * passkey is made by whoever opens the link first.
 */
export const passkeyRecord = (domain: string, address: string, passkeyHash: string) =>
  ({ type: 'TXT', host: recordHost(domain), value: `emilia-passkey=${address}:${passkeyHash}` });

export type ResolveTxt = (host: string) => Promise<string[][]>;

const resolveTxt: ResolveTxt = (host) => new Resolver({ timeout: 1500, tries: 2 }).resolveTxt(host);

/** Throws when DNS gives no answer. "No such record" is an answer. */
async function domainRecords(domain: string, resolve: ResolveTxt): Promise<string[]> {
  try {
    return (await resolve(recordHost(domain))).map((chunks) => chunks.join('').trim());
  } catch (error) {
    if (['ENOTFOUND', 'ENODATA'].includes((error as NodeJS.ErrnoException).code ?? '')) return [];
    throw error;
  }
}
/** Does the domain show every one of these records, in one look? */
export async function domainShows(domain: string, values: string | string[], resolve: ResolveTxt = resolveTxt): Promise<boolean> {
  const records = await domainRecords(domain, resolve);
  return [values].flat().every((value) => records.includes(value));
}
const ORDERS_PREFIX = 'emilia-orders=';
/**
 * What a company says about orders in its name: that all of them, or those from
 * its AI agents, count only when it signed them with its own key or they were
 * confirmed here. It says so in its own DNS, so nobody else can, and anyone can
 * read it without asking us. When records disagree the stricter one counts.
 */
export const ORDER_RULES = ['all', 'agents'] as const;
export type OrderRule = (typeof ORDER_RULES)[number];
export const orderRuleRecord = (domain: string, rule: OrderRule) => ({ type: 'TXT', host: recordHost(domain), value: `${ORDERS_PREFIX}${rule}` });
const MOST_KEYS = 20;
/** That rule, and the records with the company's own keys (see ../exchange/commitment), in one look. */
export async function companySays(domain: string, resolve: ResolveTxt = resolveTxt): Promise<{ rule: OrderRule | null; keys: string[] }> {
  const records = await domainRecords(domain, resolve);
  const keys = records.filter((record) => record.startsWith(KEY_PREFIX));
  if (keys.length > MOST_KEYS) throw new Error('too many keys'); // Not known. One of those left out could be a limit.
  return { rule: ORDER_RULES.find((rule) => records.includes(`${ORDERS_PREFIX}${rule}`)) ?? null, keys };
}
/** The accounts a domain vouches for now, by their proof. Ten at most, however many records it has. */
export async function provenNow(domain: string, resolve: ResolveTxt = resolveTxt): Promise<string[]> {
  const proofs = (await domainRecords(domain, resolve)).filter((value) => value.startsWith(PREFIX)).map((value) => value.slice(PREFIX.length));
  return [...new Set(proofs)].slice(0, 10);
}
