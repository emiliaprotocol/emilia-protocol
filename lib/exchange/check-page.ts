// SPDX-License-Identifier: Apache-2.0
// The page people keep: public/check-signed-order.html is made from this.
// A browser cannot ask DNS itself, so it asks two companies that have nothing to
// do with each other or with us, and believes only what both of them say.
import { KEY_PREFIX, readCommitment, signedText, WHY, type Commitment } from './commitment.js';
import type { Money } from './details.js';
import { normalizeDomain, recordHost } from '../standing/domain-name.js';

const byId = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const LOOKUPS = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve'];

async function records(address: string, domain: string): Promise<string[]> {
  const response = await fetch(`${address}?name=${recordHost(domain)}&type=TXT`, { headers: { accept: 'application/dns-json' }, cache: 'no-store', referrerPolicy: 'no-referrer' });
  const { Status: status, Answer: answers = [] } = await response.json();
  if (!response.ok || (status !== 0 && status !== 3)) throw new Error('no answer'); // 3: there is no such name.
  // Long records come in quoted pieces.
  return answers.filter((a: any) => a.type === 16).map((a: any) => (/^"/.test(a.data) ? [...a.data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m: RegExpMatchArray) => m[1]).join('') : a.data).trim());
}

function say(good: boolean, title: string, text: string, commitment?: Commitment) {
  const box = byId('answer');
  box.className = good ? 'yes' : 'no';
  const add = (tag: string, content: string, to: HTMLElement = box) => { const made = document.createElement(tag); made.textContent = content; to.append(made); return made; };
  box.replaceChildren();
  add('h2', title); add('p', text);
  if (!commitment) return;
  let list = add('dl', '');
  const row = (name: string, value: string) => { add('dt', name, list); add('dd', value, list); };
  const show = (value: string | number | Money) => (typeof value === 'object' ? `${value.amount} ${value.currency}` : String(value));
  row('In their words', commitment.says);
  row('Placed by', commitment.by.agent ? `${commitment.by.agent}, an AI agent acting for ${commitment.by.person}` : commitment.by.person);
  if (commitment.approvedBy) row('Approved by', commitment.approvedBy);
  row('Their key', commitment.key);
  add('h3', 'The details they wrote'); add('p', 'If something here disagrees with their words above, the words above count.');
  list = add('dl', '');
  for (const [name, { label }] of Object.entries(commitment.fields)) row(label, show(commitment.details[name]));
}

let latest = 0;
// An answer is only about what stands in the form.
byId<HTMLFormElement>('form').addEventListener('input', () => { latest += 1; byId('answer').replaceChildren(); });
byId<HTMLFormElement>('form').addEventListener('submit', async (event) => {
  event.preventDefault();
  // An answer about another file must not stand here, now or when it comes late.
  const mine = ++latest;
  byId('answer').replaceChildren();
  const answer = await check();
  if (mine === latest) say(...answer);
});

async function check(): Promise<Parameters<typeof say>> {
  const file = byId<HTMLInputElement>('file').files?.[0];
  const text = signedText(file ? await file.text() : byId<HTMLTextAreaElement>('text').value);
  const [from, to] = ['from', 'to'].map((id) => normalizeDomain(byId<HTMLInputElement>(id).value));
  if (!text || !from || !to) return [false, 'Something is missing', 'Give the signed file or its text, and type both web addresses like acme.com.'];
  let found: string[][];
  try {
    found = await Promise.all(LOOKUPS.map(async (address) => (await records(address, from)).filter((record) => record.startsWith(KEY_PREFIX)).sort()));
    if (found[0].join('\n') !== found[1].join('\n')) throw new Error('two answers'); // One of them may lack a limit.
  } catch {
    return [false, 'We could not find out', `The key of ${from} could not be looked up just now, or it is being replaced. That says nothing about the order. Do not act on it yet. Try again later.`];
  }
  const checked = await readCommitment(text, { from, to, records: found[0] });
  return checked.ok ? [true, `Yes. ${from} signed this for ${to}`, 'The signature fits the key in that company’s own domain. Act only on what stands here. The same file gets this answer every time, so make sure that you did not already fill it.', checked.commitment] : [false, 'No. Do not act on this', WHY[checked.why]];
}
