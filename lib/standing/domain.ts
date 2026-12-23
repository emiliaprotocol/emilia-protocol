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

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const PREFIX = 'emilia-domain-proof=';

/** Lower-case ASCII host name with at least two labels, or null. */
export function normalizeDomain(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const domain = value.trim().toLowerCase().replace(/\.$/, '').replace(/^www\.(?=[^.]+\.)/, '');
  const labels = domain.split('.');
  if (domain.length < 4 || domain.length > 253 || labels.length < 2 || !labels.every((label) => LABEL.test(label))) return null;
  return /^[0-9]+$/.test(labels.at(-1)!) ? null : domain; // Not an IP address.
}

const recordHost = (domain: string): string => `_emilia.${domain}`;
export const proofRecordValue = (proofHash: string): string => `${PREFIX}${proofHash}`;

export function domainProof(domain: string, secret: string): { host: string; value: string; proofHash: string } {
  const proofHash = crypto.createHash('sha256').update(`emilia-domain-v1\n${domain}\n${secret}`, 'utf8').digest('hex');
  return { host: recordHost(domain), value: proofRecordValue(proofHash), proofHash };
}
/** The record that says which directory speaks for the company. */
export const directoryRecord = (domain: string, provider: string, directory: string) =>
  ({ type: 'TXT', host: recordHost(domain), value: `emilia-directory=${provider}:${directory}` });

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
 * its AI agents, count only once they are confirmed here. It says so in its own
 * DNS, so nobody else can, and anyone can read it without asking us. When
 * records disagree the stricter one counts.
 */
export const ORDER_RULES = ['all', 'agents'] as const;
export type OrderRule = (typeof ORDER_RULES)[number];
export const orderRuleRecord = (domain: string, rule: OrderRule) => ({ type: 'TXT', host: recordHost(domain), value: `${ORDERS_PREFIX}${rule}` });
export async function orderRule(domain: string, resolve: ResolveTxt = resolveTxt): Promise<OrderRule | null> {
  const records = await domainRecords(domain, resolve);
  return ORDER_RULES.find((rule) => records.includes(`${ORDERS_PREFIX}${rule}`)) ?? null;
}
/** The accounts a domain vouches for now, by their proof. Ten at most, however many records it has. */
export async function provenNow(domain: string, resolve: ResolveTxt = resolveTxt): Promise<string[]> {
  const proofs = (await domainRecords(domain, resolve)).filter((value) => value.startsWith(PREFIX)).map((value) => value.slice(PREFIX.length));
  return [...new Set(proofs)].slice(0, 10);
}
