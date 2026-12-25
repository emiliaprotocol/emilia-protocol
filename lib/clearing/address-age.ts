// SPDX-License-Identifier: Apache-2.0
/**
 * When a web address was first registered, over RDAP. IANA says which registry
 * to ask for each ending, and we ask that one. Many registries give no date
 * (.edu, .de, .ac.uk among them), so null is ordinary and says nothing about
 * the company.
 */
import { safePinnedFetch } from '../sso/pinned-fetch.js';

const DAY = 24 * 3600_000;
const RETRY = 10 * 60_000;
const MOST_CHARS = 200_000;
const cache = new Map<string, { value: string | null; until: number }>();
const BOOTSTRAP = 'https://data.iana.org/rdap/dns.json';
let registries: { bases: Map<string, string> | null; until: number } = { bases: null, until: 0 };
let loading: Promise<Map<string, string> | null> | null = null;

// The list is kept for a day. When a new one cannot be had, the old one counts.
async function load(): Promise<Map<string, string> | null> {
  try {
    const response = await safePinnedFetch(new URL(BOOTSTRAP), { headers: { accept: 'application/json' }, timeoutMs: 2500 });
    if (!response.ok) throw new Error(`status ${response.status}`);
    const bases = new Map<string, string>();
    for (const [endings, urls] of (await response.json()).services) {
      const base = urls.find((url: string) => url.startsWith('https://'));
      if (base) for (const ending of endings) bases.set(String(ending).toLowerCase(), base.endsWith('/') ? base : `${base}/`);
    }
    if (!bases.size) throw new Error('empty');
    registries = { bases, until: Date.now() + DAY };
  } catch {
    registries = { bases: registries.bases, until: Date.now() + RETRY };
  }
  return registries.bases;
}
function bootstrap(): Promise<Map<string, string> | null> {
  if (registries.until > Date.now()) return Promise.resolve(registries.bases);
  loading ??= load().finally(() => { loading = null; });
  return loading;
}

// Only this very name is looked up. The date of acme.com says nothing about who
// made orders.acme.com, and on a shared host it would make a new name look old.
async function look(domain: string, signal: AbortSignal): Promise<{ value: string | null; answered: boolean }> {
  const none = { value: null, answered: false };
  const bases = await bootstrap();
  if (!bases) return none;
  const base = bases.get(domain.slice(domain.lastIndexOf('.') + 1));
  if (!base) return { value: null, answered: true }; // This ending has no registry to ask.
  let url = new URL(`domain/${domain}`, base);
  let response;
  for (let hop = 0; ; hop += 1) {
    // Each step is checked again, so a redirect cannot reach a private address.
    response = await safePinnedFetch(url, { headers: { accept: 'application/rdap+json' }, signal, timeoutMs: 2500 });
    if (response.status < 300 || response.status > 399) break;
    url = new URL(response.header('location') ?? '', url);
    if (url.protocol !== 'https:' || hop === 3) return none;
  }
  if (!response.ok) return none;
  const text = await response.text();
  if (text.length > MOST_CHARS) return none;
  const answer = JSON.parse(text);
  if (typeof answer?.ldhName !== 'string' || answer.ldhName.toLowerCase().replace(/\.$/, '') !== domain) return none;
  const date = Date.parse((Array.isArray(answer.events) ? answer.events : []).find((event: any) => event?.eventAction === 'registration')?.eventDate);
  return { value: Number.isFinite(date) && date <= Date.now() ? new Date(date).toISOString() : null, answered: true };
}

/** Never throws. */
export async function addressSince(domain: string): Promise<string | null> {
  const known = cache.get(domain);
  if (known && known.until > Date.now()) return known.value;
  const signal = AbortSignal.timeout(2500);
  const late = new Promise<never>((_resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
  const found = await Promise.race([look(domain, signal), late]).catch(() => ({ value: null, answered: false }));
  if (cache.size >= 5000) cache.delete(cache.keys().next().value!);
  cache.set(domain, { value: found.value, until: Date.now() + (found.answered ? DAY : RETRY) });
  return found.value;
}
