// SPDX-License-Identifier: Apache-2.0
/**
 * The reader's own look into the company's web domain, past our service. A
 * browser cannot ask the DNS directly, so it asks two public DNS services over
 * HTTPS. They learn which web address was looked up, and nothing about the
 * order. A key counts only when we and they both show it.
 */
import { companyKeys } from '../exchange/commitment.js';
import { recordHost } from '../standing/domain-name.js';

const TEST = process.env.NODE_ENV === 'production' ? undefined : process.env.NEXT_PUBLIC_CLEARING_DNS_JSON;
export const DNS_READERS: readonly string[] = Object.freeze(TEST ? [TEST] : ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve']);
const TXT = 16;

/** A long record comes in pieces, each in quotation marks. */
const joined = (data: string): string => {
  const pieces = [...data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map(([, piece]) => piece.replace(/\\(.)/g, '$1'));
  return (pieces.length ? pieces.join('') : data).trim();
};
async function ask(reader: string, company: string): Promise<string[]> {
  const response = await fetch(`${reader}?name=${encodeURIComponent(recordHost(company))}&type=TXT`, { headers: { accept: 'application/dns-json' }, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(4000) });
  const answer = await response.json();
  // 0 is an answer, 3 says there is no such name. Anything else is trouble, and trouble is no answer.
  if (!response.ok || (answer.Status !== 0 && answer.Status !== 3) || answer.TC) throw new Error('no answer');
  return (Array.isArray(answer.Answer) ? answer.Answer : []).filter((record: any) => record?.type === TXT && typeof record.data === 'string').map((record: any) => joined(record.data));
}
/** What the domain shows, or null when nobody could be reached. */
export async function askOwnDns(company: string): Promise<string[] | null> {
  const answers = await Promise.allSettled(DNS_READERS.map((reader) => ask(reader, company)));
  const heard = answers.flatMap((answer) => (answer.status === 'fulfilled' ? [answer.value] : []));
  return heard.length ? [...new Set(heard.flat())] : null;
}

/** Who saw the key: the reader's computer too, only our service, or only our service so far while the reader's computer looked and did not find it. */
export type SeenBy = 'you' | 'us' | 'not_yet';
/** Keys that both show, with every line about them, since each line can hold a limit. */
export function bothShow(ours: string[], own: string[] | null): { keys: string[]; seenBy: SeenBy } {
  if (own === null) return { keys: ours, seenBy: 'us' };
  const known = (records: string[]) => new Set(companyKeys(records).map(({ key }) => key));
  const [here, there] = [known(ours), known(own)];
  const keys = [...new Set([...ours, ...own])].filter((record) => companyKeys([record]).some(({ key }) => here.has(key) && there.has(key)));
  return { keys, seenBy: keys.length === 0 && here.size > 0 ? 'not_yet' : 'you' };
}
