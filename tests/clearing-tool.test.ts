// SPDX-License-Identifier: Apache-2.0
/**
 * The command line tool, run as a company would run it, against a stand-in for
 * the service on this computer and a pretend DNS. And the test vectors that
 * somebody else's checker can be held against.
 */
import { execFile } from 'node:child_process';
import { createHash, pbkdf2Sync } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { companyKeys, parts } from '../lib/exchange/commitment.js';
import { ACCOUNT_ROUNDS, accountFacts, entryPrint, orderFacts, readEntry, readTakeBack, requestFrom, requestHolds, signEntry, signTakeBack } from '../lib/clearing/entry.js';
import { decide } from '../lib/clearing/verdict.js';
import vectors from './fixtures/clearing-vectors.json';

const path = (relative: string) => fileURLToPath(new URL(relative, import.meta.url));
const run = promisify(execFile);
const usd = (amount: string) => ({ amount, currency: 'USD' });

describe('the test vectors', () => {
  const { company } = vectors;
  const records = [vectors.keys.people.dns_value, vectors.keys.agents.dns_value];
  const signer = { company, key: vectors.keys.people.public, secret: vectors.keys.people.test_private_seed };
  const factsOf = (written: Record<string, string>) => ('account' in written
    ? accountFacts(written.account, written.bank)
    : orderFacts(written.number, { amount: written.total, currency: written.currency }, written.postcode));

  it('write facts, the text and the fingerprint the same way, slowly for a bank account', async () => {
    for (const { written, facts, method, text, salt, rounds, fingerprint } of vectors.fingerprints as any[]) {
      expect(factsOf(written)).toEqual(facts);
      let own: Buffer;
      if (facts.kind === 'account') {
        expect([method, rounds, salt]).toEqual(['PBKDF2-SHA-256', ACCOUNT_ROUNDS, JSON.stringify(['emilia-entry-v1', company, 'account'])]);
        own = pbkdf2Sync(text, salt, rounds, 32, 'sha256');
      } else {
        expect(method).toBe('SHA-256');
        own = createHash('sha256').update(text).digest();
      }
      expect(own.toString('base64url')).toBe(fingerprint);
      expect(await entryPrint(company, facts)).toBe(fingerprint);
    }
  }, 30_000);
  it('sign to the same entry and take-back again, and read them', async () => {
    const [{ facts }] = vectors.fingerprints;
    const { entry, take_back: back } = vectors;
    expect(await signEntry(signer, facts as any, { days: 90, now: () => entry.payload.iat * 1000 })).toBe(entry.signed);
    expect(await signTakeBack(signer, 'order', entry.payload.print, () => back.payload.iat * 1000)).toBe(back.signed);
    expect(await readEntry(entry.signed, { from: company, facts: facts as any, records, now: () => entry.payload.iat * 1000 })).toMatchObject({ ok: true });
    expect(await readTakeBack(back.signed, { from: company, records, now: () => back.payload.iat * 1000 })).toMatchObject({ print: entry.payload.print });
  });
  it('give the written answer in every case', async () => {
    expect(vectors.cases.map((each) => each.verdict)).toEqual(expect.arrayContaining(['clears', 'does_not_clear', 'taken_back', 'ran_out', 'nothing_in', 'not_here']));
    for (const each of vectors.cases) {
      const answer = { company, keys: each.keys, rule: each.rule as null, since: '2027-01-01T00:00:00Z', has: each.has, address_since: null, address_name: null, looks_like: [], entries: each.entries, take_backs: each.take_backs };
      const verdict = await decide(answer, each.facts as any, () => Date.parse(each.now));
      expect(verdict.says, each.name).toBe(each.verdict);
      if (verdict.says === 'clears') expect(verdict.addressOpen, each.name).toBe(each.address_open);
      if (verdict.says === 'does_not_clear') expect(verdict.firm, each.name).toBe(each.firm);
      if (verdict.says === 'taken_back') expect(verdict.replaced, each.name).toBe(each.replaced);
    }
  }, 30_000);
  it('are plainly marked as test keys', () => expect(vectors.note).toContain('TEST ONLY'));
});

it('the made files are up to date and need nothing but Node', async () => {
  await run(process.execPath, [path('../scripts/build-clearinghouse.mjs'), '--check']);
  const tool = await readFile(path('../public/emilia-clearinghouse.mjs'), 'utf8');
  const imported = [...tool.matchAll(/^import .* from "([^"]+)"/gm)].map(([, from]) => from);
  expect(imported.length).toBeGreaterThan(0);
  for (const from of imported) expect(from).toMatch(/^node:/);
}, 30_000);

describe('the tool', () => {
  const company = 'northwind.example';
  const secret = 'test only passphrase 123';
  let folder: string, server: Server, address: string;
  let dns: Record<string, string[]> = {};
  interface Kept { id: string; kind: 'order' | 'account'; print: string; signed: string; note: string; key: string; signed_at: string; holds_until: string; put_in: string }
  let kept: Kept[] = [];
  interface Back { signed: string; print: string; at: number; replaced: boolean }
  let backs = new Map<string, Back>();
  const families = new Map<string, string>();
  /** What the stand-in says, when a test wants to see it said. */
  let lie: string[] | null = null;
  let alike: string[] = [];
  /** What the stand-in says about the address itself. */
  let said: object = {};
  let since = '2026-01-01T00:00:00Z';
  const long = '2026-01-01T00:00:00Z';
  let cameIn = long;
  let skew = 0;
  let room = Infinity;
  const endOf = (print: string, placeless = families.get(print)) => [...backs.values()].filter((back) => back.print === print || (!back.replaced && back.print === placeless)).sort((a, b) => b.at - a.at)[0];
  const ended = (entry: Kept) => { const back = endOf(entry.print); return back && back.at >= Date.parse(entry.signed_at) ? back : null; };

  const writeDns = () => writeFile(join(folder, 'dns.json'), JSON.stringify(dns));
  const lines = () => dns[`_emilia.${company}`] ?? [];
  const tool = async (args: string[], env: Record<string, string> = {}) => {
    const all = { PATH: process.env.PATH!, EMILIA_KEY_PASSPHRASE: secret, EMILIA_SERVER: address, EMILIA_TEST_DNS: join(folder, 'dns.json'), ...env };
    try {
      const { stdout, stderr } = await run(process.execPath, [path('../public/emilia-clearinghouse.mjs'), ...args], { cwd: folder, env: all as any });
      return { code: 0, out: stdout + stderr };
    } catch (error: any) { return { code: error.code as number, out: `${error.stdout}${error.stderr}` }; }
  };
  const open = () => kept.filter((entry) => !ended(entry));

  async function handle(method: string, url: URL, body: string, token?: string): Promise<[number, object]> {
    const route = url.pathname.replace('/api/v1/clearing', '');
    const input = body ? JSON.parse(body) : {};
    if (route === '/company') return [200, {}];
    if (route === '/check') {
      const found = kept.filter((entry) => input.prints.includes(entry.print));
      return [200, {
        company: input.company, keys: lie ?? lines(), rule: null, since, has: { order: kept.some((entry) => entry.kind === 'order'), account: kept.some((entry) => entry.kind === 'account') }, address_since: null, address_name: null, looks_like: alike, ...said,
        entries: found.map((entry) => ({ signed: entry.signed, taken_back: ended(entry)?.signed ?? null, put_in: cameIn, key_since: cameIn })),
        take_backs: [...backs.values()].filter(({ print }) => input.prints.includes(print)).map(({ signed }) => signed),
      }];
    }
    const from = requestFrom(token)!;
    const key = parts(token!, 4000)!.header.kid as string;
    const agent = companyKeys(lines()).some((line) => line.key === key && line.by === 'agents');
    const records = agent && route === '/entries' && method === 'POST' ? lines().map((line) => line.replace(/;by=agents.*$/, '')) : lines();
    if (!await requestHolds(token, { from, method, path: url.pathname, body, records })) return [401, { type: 'x/not_signed_in', detail: 'Not signed in.' }];
    if (route === '/join') return [200, { company: from, since }];
    if (route === '/entries' && method === 'GET') return [200, { entries: kept.map(({ signed, put_in, ...entry }) => ({ ...entry, taken_back_at: ended({ signed, put_in, ...entry }) ? new Date(endOf(entry.print)!.at).toISOString() : null, checks: 0, last_checked_at: null })), next: null }];
    const end = async (signs: string[]) => {
      let count = 0;
      for (const signed of signs) {
        const back = (await readTakeBack(signed, { from, records: lines() }))!;
        const before = open().length;
        backs.set(`${back.print} ${back.replaced}`, { signed, print: back.print, at: back.at, replaced: back.replaced });
        count += before - open().length;
      }
      return { ended: count, still: 0 };
    };
    if (route === '/entries') {
      const reads = await Promise.all(input.entries.map(({ signed }: any) => readEntry(signed, { from, records: lines() })));
      // As clearing_keep does it: what is replaced holds still, and what was canceled or replaced stays out.
      const replaces = await Promise.all((input.take_backs ?? []).map((signed: string) => readTakeBack(signed, { from, records: lines() })));
      if (replaces.some((back: any) => !back.replaced)) return [400, { type: 'x/invalid_request', detail: 'replaced' }];
      if (replaces.some((back: any) => !open().some((entry) => entry.print === back.print))) return [409, { type: 'x/out_of_date', detail: 'Look again.' }];
      const skipped = input.entries.flatMap(({ placeless: given }: any, index: number) => {
        const print = reads[index].entry?.print;
        const placeless = reads[index].entry?.kind === 'account' ? print : given; // A bank account has no other form.
        families.set(print, placeless);
        const last = (which: (back: Back) => boolean) => Math.max(0, ...[...backs.values()].filter(which).map(({ at }) => at));
        const holds = open().some((entry) => families.get(entry.print) === placeless);
        const own = last((each) => each.print === print);
        const order = last((each) => families.get(each.print) === placeless && (!each.replaced || !holds));
        const over = Math.max(own, order);
        const had = kept.find((entry) => entry.print === print);
        const known = (had && (!ended(had) || Date.parse(had.signed_at) > over))
          || (!own && kept.some((entry) => replaces.some((back: any) => back.print === entry.print) && families.get(entry.print) === placeless && Date.parse(entry.signed_at) > order));
        const back = Math.max(0, ...[...backs.values(), ...replaces as Back[]].flatMap((each) => (each.print === print || (!each.replaced && each.print === placeless) ? [each.at] : [])));
        return (reads[index].entry?.signedAt <= back) || (over && !input.again && !known) ? [index] : [];
      });
      const fresh = reads.filter(({ entry }: any, index: number) => !skipped.includes(index) && !open().some(({ print }) => print === entry?.print)).length;
      if (open().length - replaces.length + fresh > room) return [409, { type: 'x/plan_full', detail: 'The free plan is full.' }];
      if (replaces.length && skipped.length) return [200, { kept: 0, already: 0, taken_back: skipped, ended: 0, still: 0 }];
      const gone = input.take_backs ? await end(input.take_backs) : {};
      let added = 0;
      for (const [index, { signed, note, placeless }] of input.entries.entries()) {
        if (skipped.includes(index)) continue;
        if (typeof placeless !== 'string' && reads[index].entry?.kind === 'order') return [400, { type: 'x/invalid_request', detail: 'placeless' }];
        const read = await readEntry(signed, { from, records: lines() });
        if (!read.ok) return [400, { type: 'x/invalid_request', detail: read.why }];
        const { entry } = read;
        const at = kept.findIndex((each) => each.print === entry.print);
        const row = { id: String(at < 0 ? kept.length : at), kind: entry.kind, print: entry.print, signed, note, key: entry.key, signed_at: new Date(entry.signedAt).toISOString(), holds_until: new Date(entry.holdsUntil).toISOString(), put_in: cameIn };
        if (at < 0) kept.push(row); else kept[at] = row;
        added += 1;
      }
      return [200, { kept: added, already: 0, taken_back: skipped, ...gone }];
    }
    return [200, await end(input.take_backs)];
  }

  beforeAll(async () => {
    folder = await mkdtemp(join(tmpdir(), 'clearing-tool-'));
    await writeDns();
    server = createServer((request, response) => {
      let body = '';
      request.on('data', (chunk) => { body += chunk; });
      request.on('end', async () => {
        const [status, value] = await handle(request.method!, new URL(request.url!, address), body, request.headers['x-emilia-signed'] as string | undefined);
        response.writeHead(status, { 'content-type': 'application/json', date: new Date(Date.now() + skew).toUTCString() }).end(JSON.stringify(value));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    address = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });
  afterAll(async () => { server.close(); await rm(folder, { recursive: true, force: true }); });

  const addLine = async (out: string) => {
    dns = { [`_emilia.${company}`]: [...lines(), /emilia-key=\S+/.exec(out)![0]] };
    await writeDns();
  };
  const put = (...more: string[]) => tool(['put', 'orders.csv', '--key', `${company}-key.json`, ...more]);
  const csv = (...rows: string[]) => writeFile(join(folder, 'orders.csv'), `PO number,Total,Currency,Ship to ZIP,Supplier\n${rows.join('\n')}\n`);
  const [a, b, c, d] = ['PO-1,100.00,USD,02138,Arden Parts', 'PO-2,200,USD,02138,Arden Parts', 'PO-3,300,USD,,Arden Parts', 'PO-4,400,USD,02138,Arden Parts'];

  it('makes a key file, does nothing until the line is in the web domain, then puts orders in once', async () => {
    const made = await tool(['key', company]);
    expect(made).toMatchObject({ code: 0, out: expect.stringContaining('_emilia.northwind.example') });
    const file = await readFile(join(folder, `${company}-key.json`), 'utf8');
    expect(made.out).not.toContain(secret);
    expect(made.out).not.toContain(JSON.parse(file).sealed);
    expect(await tool(['key', company])).toMatchObject({ code: 2, out: expect.stringContaining('do not write over') });

    await csv(a, b, c, d);
    expect(await put()).toMatchObject({ code: 2, out: expect.stringContaining('not in your web domain yet') });
    await addLine(made.out);
    expect(await put()).toMatchObject({ code: 0, out: 'northwind.example: 4 orders put in, 0 already in, 0 rows refused.\n' });
    expect(await put()).toMatchObject({ code: 0, out: 'northwind.example: 0 orders put in, 4 already in, 0 rows refused.\n' });
    expect(kept.map((entry) => entry.note).join()).not.toContain('Arden');
    const listed = await tool(['list', '--key', `${company}-key.json`, '--json']);
    expect(JSON.parse(listed.out).map((row: any) => row.note.number).sort()).toEqual(['PO-1', 'PO-2', 'PO-3', 'PO-4']);
    expect(await put('--days', '20')).toMatchObject({ code: 0 });
  }, 60_000);

  it('ends with 0 only when it clears, 1 when it does not, 2 when it could not find out or is not sure', async () => {
    const check = (...facts: string[]) => tool(['check', company, ...facts]);
    expect(await check('PO-1', '100.00', 'USD', '02138')).toMatchObject({ code: 0, out: expect.stringContaining('CLEARS. northwind.example signed that order PO-1 for 100 USD') });
    expect(await check('PO-1', '100.01', 'USD', '02138')).toMatchObject({ code: 1, out: expect.stringContaining('DOES NOT CLEAR') });
    // Signed without a ZIP: not sure, and nothing typed passes that.
    expect(await check('3', '300', 'USD', '10001', '--allow-new')).toMatchObject({ code: 2, out: expect.stringMatching(/^NOT SURE YET[\s\S]*did not sign where this order goes/) });
    expect(JSON.parse((await check('PO-1', '100', 'USD', '02138', '--json')).out)).toMatchObject({ sure: true, warnings: [], verdict: { says: 'clears' } });
    since = cameIn = new Date().toISOString();
    expect(await check('PO-1', '100', 'USD', '02138')).toMatchObject({ code: 2, out: expect.stringMatching(/joined the clearinghouse 0 days ago[\s\S]*key that signed this came in/) });
    expect(await check('PO-1', '100', 'USD', '02138', '--allow-new')).toMatchObject({ code: 0, out: expect.stringContaining('joined the clearinghouse') });
    since = cameIn = long;
    alike = ['n0rthwind.example'];
    expect(await check('PO-1', '100', 'USD', '02138')).toMatchObject({ code: 0 }); // Here for a year: a look-alike cannot hold back its yes.
    since = new Date(Date.now() - 40 * 86_400_000).toISOString();
    expect(await check('PO-1', '100', 'USD', '02138', '--allow-new')).toMatchObject({ code: 2, out: expect.stringContaining('look like this one: n0rthwind.example') });
    alike = [];
    since = long;
    expect((await check('PO-1', '1.200', 'USD')).code).toBe(2);
    lie = ['emilia-key=' + 'A'.repeat(43)];
    expect(await check('PO-1', '100', 'USD', '02138')).toMatchObject({ code: 2, out: expect.stringContaining('not the ones that the server sent') });
    lie = null;
    expect((await tool(['check', company, 'PO-1', '100', 'USD', '--server', 'http://127.0.0.1:1'])).code).toBe(2);
  }, 60_000);

  it('is never sure about an address listed as a fake, or one that looks like a real one', async () => {
    const check = (...more: string[]) => tool(['check', company, 'PO-1', '100', 'USD', '02138', ...more]);
    said = { listed_fake: { address: company, real: 'northwind.edu', name: 'Northwind University', source: 'https://www.northwind.edu/notice', read: '2026-12-25', verify: null }, stands_for: 'northwind.edu' };
    const listed = await check('--allow-new');
    expect(listed.code).toBe(2);
    expect(listed.out).toMatch(/^NOT SURE YET/);
    expect(listed.out).toContain('Northwind University lists northwind.example as a fake used in its name. Its own address is northwind.edu. Source: https://www.northwind.edu/notice');
    expect(listed.out).not.toContain('looks like');
    expect(JSON.parse((await check('--json')).out)).toMatchObject({ sure: false });
    said = { stands_for: 'northwind.edu' };
    expect(await check()).toMatchObject({ code: 0 }); // Here for a year: a likeness alone cannot hold back its yes.
    since = new Date(Date.now() - 40 * 86_400_000).toISOString();
    expect(await check('--allow-new')).toMatchObject({ code: 2, out: expect.stringContaining('northwind.example looks like northwind.edu, which is a real address and another one.') });
    since = long;
    said = { listed_fake: null, stands_for: null, notice: null };
    expect(await check()).toMatchObject({ code: 0 });
    said = {};
  }, 60_000);

  it('takes back only when asked, never more than half without --yes, and does not bring an order back by itself', async () => {
    await csv(a);
    expect(await put()).toMatchObject({ code: 0 });
    expect(open()).toHaveLength(4);
    expect(await put('--take-back-missing')).toMatchObject({ code: 2, out: expect.stringContaining('3 of your 4 open orders') });
    expect(open()).toHaveLength(4);
    await csv(a, b, c, 'PO-9,abc,USD,,x');
    expect(await put('--take-back-missing')).toMatchObject({ code: 1, out: expect.stringContaining('Nothing was taken back') });
    expect(open()).toHaveLength(4);
    await csv(a, b, c);
    expect(await put('--take-back-missing')).toMatchObject({ code: 0, out: expect.stringContaining('1 taken back') });
    expect(open()).toHaveLength(3);
    await csv(a, b, c, d);
    expect(await put()).toMatchObject({ code: 1, out: expect.stringContaining('1 left out because it was canceled or replaced before') });
    expect(await put('--again')).toMatchObject({ code: 0, out: expect.stringContaining('1 order put in') });
    expect(await tool(['take-back', 'PO-2', '200', 'USD', '02138', '--key', `${company}-key.json`])).toMatchObject({ code: 0, out: expect.stringContaining('no longer clears') });
    expect((await tool(['check', company, 'PO-2', '200', 'USD', '02138'])).code).toBe(1);
    // The same order, now without its ZIP: the old form is taken back first and the new one still clears.
    await csv(a, 'PO-3,300,USD,,Arden Parts', 'PO-4,400,USD,,Arden Parts');
    expect(await put('--take-back-missing')).toMatchObject({ code: 0, out: expect.stringContaining('1 taken back') });
    expect((await tool(['check', company, 'PO-4', '400', 'USD'])).out).toContain('did not sign where this order goes');
    await csv(a, b, c, d);
    expect(await put('--again')).toMatchObject({ code: 0 });
    expect((await tool(['check', company, 'PO-4', '400', 'USD', '02138'])).code).toBe(0);
  }, 60_000);

  it('gives AI agents a key with a limit, and leaves what they put in alone', async () => {
    const made = await tool(['key', company, '--agents', '--limit', '5000 USD', '--key', `${company}-key.json`], { EMILIA_OWN_KEY_PASSPHRASE: secret });
    expect(made.out).toContain(';by=agents;max=5000USD');
    await addLine(made.out);
    await writeFile(join(folder, 'agent.csv'), 'PO number,Total,Currency,Ship to ZIP\nA-1,940,USD,02138\nA-2,7000,USD,02138\n');
    const agentKey = `${company}-agent-key.json`;
    expect(await tool(['put', 'agent.csv', '--key', agentKey])).toMatchObject({ code: 1, out: expect.stringMatching(/1 order put in[\s\S]*over this key's limit/) });
    expect(await tool(['account', 'GB82WEST12345698765432', '--key', agentKey])).toMatchObject({ code: 2, out: expect.stringContaining('Use your own key') });
    expect((await tool(['list', '--key', agentKey])).code).toBe(2);
    expect(await tool(['check', company, 'A-1', '940', 'USD', '02138'])).toMatchObject({ code: 0, out: expect.stringContaining('It was placed by an AI agent.') });
    // Your own key opens what the agent wrote beside its order.
    const mine = await tool(['list', '--key', `${company}-key.json`, '--json']);
    expect(JSON.parse(mine.out).map((row: any) => row.note?.number)).toContain('A-1');
    const honest = kept.find((entry) => entry.key !== kept[0].key)!;
    const other = kept.find((entry) => entry.print !== honest.print)!;
    const [note] = [honest.note];
    honest.note = other.note;
    const swapped = await tool(['list', '--key', `${company}-key.json`]);
    expect(swapped.out).toMatch(/put in with another key|note does not match/);
    honest.note = note;
    await csv(a, b, c, d);
    // PO-4 without its ZIP is left from before. Taking it back leaves the one with the ZIP clearing, and the agent's order alone.
    expect(await put('--take-back-missing')).toMatchObject({ code: 0, out: expect.stringContaining('1 taken back') });
    expect((await tool(['check', company, 'PO-4', '400', 'USD', '02138'])).code).toBe(0);
    expect((await tool(['check', company, 'A-1', '940', 'USD', '02138'])).code).toBe(0);
    const example = await run(process.execPath, [path('../examples/clearinghouse/agent.mjs')], {
      cwd: folder, env: { PATH: process.env.PATH, EMILIA_KEY_PASSPHRASE: secret, EMILIA_SERVER: address, EMILIA_TEST_DNS: join(folder, 'dns.json'), EMILIA_TOOL: path('../public/emilia-clearinghouse.mjs'), EMILIA_KEY_FILE: agentKey } as any,
    });
    expect(example.stdout).toContain('1 order put in');
  }, 60_000);

  it('says when an older version still clears, and takes it back with --replace', async () => {
    await csv('90,18000,USD,02138,Arden Parts');
    expect((await put()).code).toBe(0);
    await csv('90,17000,USD,02138,Arden Parts');
    expect(await put()).toMatchObject({ code: 0, out: expect.stringContaining('Order 90 is in already for 18,000.00 USD, ZIP 02138. The old version still clears.') });
    expect((await tool(['check', company, '90', '18000', 'USD', '02138'])).code).toBe(0);
    // Taking back one version names the other, and is not done until that is gone too.
    expect(await tool(['take-back', '90', '18000', 'USD', '02138', '--key', `${company}-key.json`])).toMatchObject({ code: 2, out: expect.stringContaining('Still clears: order 90 for 17000 USD') });
    await csv('91,5,USD,02138,Arden Parts');
    await put();
    await csv('91,6,USD,02138,Arden Parts');
    expect(await put('--replace')).toMatchObject({ code: 0, out: expect.stringContaining('1 taken back') });
    expect((await tool(['check', company, '91', '5', 'USD', '02138'])).code).toBe(1);
    expect((await tool(['check', company, '91', '6', 'USD', '02138'])).code).toBe(0);
    const agentKey = `${company}-agent-key.json`;
    expect(await tool(['put', 'orders.csv', '--key', agentKey, '--again'])).toMatchObject({ code: 2, out: expect.stringContaining('cannot put back what was canceled') });
  }, 60_000);

  it('asks before a file goes back to an old version, and always leaves one that clears', async () => {
    const clears = async (...facts: string[]) => (await tool(['check', company, '95', ...facts, '--allow-new'])).out.split('.')[0].split('\n')[0];
    const night = async (row: string, ...more: string[]) => { await csv(row); return put('--replace', ...more); };
    for (const total of ['1200', '1300']) {
      expect(await night(`95,${total},USD,02138,Arden Parts`)).toMatchObject({ code: 0, out: expect.stringContaining('1 order put in') });
      expect(await clears(total, 'USD', '02138')).toMatch(/^CLEARS/);
    }
    // The total changes back. That may just as well be an old file, so the script says it and changes nothing.
    expect(await night('95,1200,USD,02138,Arden Parts')).toMatchObject({ code: 1, out: expect.stringMatching(/Left out, because it was canceled or replaced before: 95[\s\S]*The old version still clears\. What should replace it was canceled or replaced before/) });
    expect([await clears('1200', 'USD', '02138'), await clears('1300', 'USD', '02138')]).toEqual([expect.stringMatching(/^DOES NOT CLEAR/), expect.stringMatching(/^CLEARS/)]);
    expect(await put('--replace', '--again')).toMatchObject({ code: 0, out: expect.stringContaining('1 taken back') });
    expect([await clears('1200', 'USD', '02138'), await clears('1300', 'USD', '02138')]).toEqual([expect.stringMatching(/^CLEARS/), expect.stringMatching(/^DOES NOT CLEAR/)]);
    // The file loses its ZIP column, first without --replace, as the script itself says.
    await csv('95,1200,USD,,Arden Parts');
    expect(await put()).toMatchObject({ code: 0, out: expect.stringContaining('Run again with --replace') });
    expect(await put('--replace')).toMatchObject({ code: 0, out: expect.stringContaining('1 order put in, 0 already in, 1 taken back') });
    expect(await clears('1200', 'USD', '02138')).toMatch(/^NOT SURE YET/); // In, only the place is not signed.
    expect(await night('95,1200,USD,02138,Arden Parts')).toMatchObject({ code: 1 });
    expect(await clears('1200', 'USD', '02138')).toMatch(/^NOT SURE YET/);
    expect(await put('--replace', '--again')).toMatchObject({ code: 0 });
    expect(await clears('1200', 'USD', '02138')).toMatch(/^CLEARS/);
  }, 60_000);

  it('keeps the old version, and says so with a 1, when the new one was canceled before', async () => {
    const key = ['--key', `${company}-key.json`];
    await csv('96,50,USD,02138,Arden Parts');
    await put();
    expect(await tool(['take-back', '96', '50', 'USD', '02138', ...key])).toMatchObject({ code: 0 });
    await csv('96,60,USD,02138,Arden Parts');
    await put();
    await csv('96,50,USD,02138,Arden Parts', '97,1,USD,02138,Arden Parts');
    expect(await put('--replace')).toMatchObject({ code: 1, out: expect.stringMatching(/1 order put in[\s\S]*Left out, because it was canceled or replaced before: 96[\s\S]*The old version still clears\. What should replace it was canceled or replaced before/) });
    expect((await tool(['check', company, '96', '60', 'USD', '02138'])).code).toBe(0);
    expect(await put('--replace', '--again')).toMatchObject({ code: 0 });
    expect([(await tool(['check', company, '96', '60', 'USD', '02138'])).code, (await tool(['check', company, '96', '50', 'USD', '02138'])).code]).toEqual([1, 0]);
  }, 60_000);

  it('leaves out an old version that a second file still has, and says so', async () => {
    await csv('94,1200,USD,02138,Arden Parts');
    await put();
    await csv('94,1300,USD,02138,Arden Parts');
    expect(await put('--replace')).toMatchObject({ code: 0, out: expect.stringContaining('1 taken back') });
    await csv('94,1200,USD,02138,Arden Parts');
    expect(await put()).toMatchObject({ code: 1, out: expect.stringMatching(/0 orders put in[\s\S]*Left out, because it was canceled or replaced before: 94[\s\S]*in already for 1,300\.00 USD/) });
    expect(await tool(['check', company, '94', '1200', 'USD', '02138'])).toMatchObject({ code: 1, out: expect.stringContaining('this version is out of date') });
    expect((await tool(['check', company, '94', '1300', 'USD', '02138'])).code).toBe(0);
  }, 60_000);

  it('takes back one of two shipments, and names all it ends when a row has no ZIP', async () => {
    const key = ['--key', `${company}-key.json`];
    const check = async (zip: string) => (await tool(['check', company, '98', '70', 'USD', zip])).code;
    await csv('98,70,USD,02138,Arden Parts', '98,70,USD,60607,Arden Parts');
    await put();
    expect(await tool(['take-back', '98', '70', 'USD', '02138', ...key])).toMatchObject({ code: 2, out: expect.stringContaining('Still clears: order 98 for 70 USD, ZIP 60607') });
    expect([await check('02138'), await check('60607')]).toEqual([1, 0]);
    // A wrong ZIP ends nothing.
    expect(await tool(['take-back', '98', '70', 'USD', '99999', ...key])).toMatchObject({ code: 2, out: expect.stringContaining('found no open entry') });
    expect(await check('60607')).toBe(0);
    await csv('98,70,USD,,Arden Parts');
    await put('--again');
    expect(await tool(['take-back', '98', '70', 'USD', '60607', ...key])).toMatchObject({ code: 0, out: expect.stringMatching(/Taken back: order 98 for 70 USD, (no ZIP|ZIP 60607)[\s\S]*Taken back: order 98 for 70 USD/) });
    expect(await check('60607')).toBe(1);
  }, 60_000);

  it('puts orders in before it takes back what a colleague put in with another key', async () => {
    const before = { kept, backs };
    kept = []; backs = new Map();
    const made = await tool(['key', company, '--out', 'colleague.json']);
    await addLine(made.out);
    const theirs = async (...rows: string[]) => { await writeFile(join(folder, 'theirs.csv'), `PO number,Total,Currency,Ship to ZIP\n${rows.join('\n')}\n`); return tool(['put', 'theirs.csv', '--key', 'colleague.json']); };
    const check = async (number: string, total: string, zip: string) => (await tool(['check', company, number, total, 'USD', zip])).code;
    const nightly = () => put('--take-back-missing', '--yes');
    try {
      // The colleague has the order with another ZIP. The file wins, and the order clears all the time.
      expect(await theirs('81,80,USD,02138')).toMatchObject({ code: 0 });
      await csv('80,10,USD,02138,Arden Parts', '81,80,USD,60607,Arden Parts');
      expect(await nightly()).toMatchObject({ code: 0, out: expect.stringMatching(/2 orders put in, 0 already in, 1 taken back, 0 rows/) });
      expect([await check('81', '80', '02138'), await check('81', '80', '60607')]).toEqual([1, 0]);
      expect(await nightly()).toMatchObject({ code: 0, out: expect.stringMatching(/0 orders put in, 2 already in, 0 taken back, 0 rows/) });
      // The colleague changed a total, and the file does not know yet: the new version stays, and the script says so.
      await csv('80,10,USD,02138,Arden Parts', '81,80,USD,60607,Arden Parts', '82,1200,USD,02138,Arden Parts');
      expect(await nightly()).toMatchObject({ code: 0 });
      expect(await theirs('82,1300,USD,02138')).toMatchObject({ code: 0 });
      await tool(['take-back', '82', '1200', 'USD', '02138', '--key', 'colleague.json']);
      expect(await nightly()).toMatchObject({ code: 1, out: expect.stringMatching(/Left out[^\n]*: 82\.[\s\S]*1 order put in with another key is not in this file and still clears/) });
      expect([await check('82', '1200', '02138'), await check('82', '1300', '02138')]).toEqual([1, 0]);
      expect(await put('--take-back-missing', '--yes', '--again')).toMatchObject({ code: 0, out: expect.stringMatching(/1 order put in, 2 already in, 1 taken back/) });
      expect([await check('82', '1200', '02138'), await check('82', '1300', '02138')]).toEqual([0, 1]);
      // What is missing fills the plan: then it goes first.
      expect(await theirs('83,30,USD,02138')).toMatchObject({ code: 0 });
      room = 4;
      await csv('80,10,USD,02138,Arden Parts', '81,80,USD,60607,Arden Parts', '82,1200,USD,02138,Arden Parts', '84,40,USD,02138,Arden Parts');
      expect(await nightly()).toMatchObject({ code: 0, out: expect.stringMatching(/1 order put in, 3 already in, 1 taken back/) });
      expect([await check('83', '30', '02138'), await check('84', '40', '02138')]).toEqual([1, 0]);
    } finally { ({ kept, backs } = before); room = Infinity; }
  }, 90_000);

  describe.each(['source', 'bundle'])('the check before a payment (%s)', (target) => {
    const account = '000123456789', bank = '021000021', thief = '000999888777';
    const beneficiary = (details: object, more: object = {}) => ({
      beneficiary: { type: 'BANK_ACCOUNT', entity_type: 'COMPANY', company_name: 'Arden Parts', bank_details: { account_currency: 'USD', bank_country_code: 'US', account_name: 'Arden Parts', ...details } },
      transfer_methods: ['LOCAL'], ...more,
    });
    const good = { account_number: account, account_routing_type1: 'aba', account_routing_value1: bank };
    const load = () => target === 'source' ? import('../lib/clearing/pay.js') : import(/* @vite-ignore */ `file://${path('../public/emilia-pay-check.mjs')}`);
    const options = () => ({ server: address });
    beforeAll(async () => {
      process.env.EMILIA_TEST_DNS = join(folder, 'dns.json');
      expect(await tool(['account', account, bank, '--key', `${company}-key.json`])).toMatchObject({ code: 0, out: expect.stringContaining('ending 6789 is in') });
    });
    afterAll(() => { delete process.env.EMILIA_TEST_DNS; });

    it('says pay for the account that the supplier signed, and no for the one a thief sent', async () => {
      const { checkAirwallex, checkPayee } = await load();
      expect(await checkPayee(company, { account, bank }, options())).toMatchObject({ pay: true, says: 'clears', look: [] });
      expect(await checkAirwallex(company, beneficiary(good), options())).toMatchObject({ pay: true, says: 'clears' });
      const swapped = await checkAirwallex(company, beneficiary({ ...good, account_number: thief }), options());
      expect(swapped).toMatchObject({ pay: false, says: 'does_not_clear' });
      expect(swapped.why).toContain('Do not pay into it');
      expect(swapped.why).not.toContain(thief);
      expect(await checkAirwallex(company, beneficiary({ ...good, account_routing_value1: '011000015' }), options())).toMatchObject({ pay: false });
    });
    it('stops saying pay once the supplier takes the account back, and the tool says so when it stays out', async () => {
      const { checkPayee } = await load();
      const key = ['--key', `${company}-key.json`];
      expect((await tool(['take-back', '--account', account, bank, ...key])).code).toBe(0);
      expect(await checkPayee(company, { account, bank }, options())).toMatchObject({ pay: false, says: 'taken_back' });
      expect(await tool(['account', account, bank, ...key])).toMatchObject({ code: 1, out: expect.stringContaining('is NOT in. It was taken back before') });
      expect(await checkPayee(company, { account, bank }, options())).toMatchObject({ pay: false, says: 'taken_back' });
      await new Promise((resolve) => setTimeout(resolve, 1100));
      expect(await tool(['account', account, bank, ...key, '--again'])).toMatchObject({ code: 0 });
      expect(await checkPayee(company, { account, bank }, options())).toMatchObject({ pay: true, says: 'clears' });
    }, 60_000);
    it('needs every code to clear that the money can go by', async () => {
      const { checkAirwallex, fromAirwallex } = await load();
      const both = beneficiary({ ...good, swift_code: 'ARDNUS33' }, { transfer_methods: ['LOCAL', 'SWIFT'] });
      expect(fromAirwallex(both)).toEqual([{ account, bank }, { account, bank: 'ARDNUS33' }]);
      expect(await checkAirwallex(company, both, options())).toMatchObject({ pay: false, says: 'does_not_clear' });
      expect(fromAirwallex(beneficiary({ ...good, swift_code: 'ARDNUS33' }))).toHaveLength(2);
      const british = { bank_country_code: 'GB', swift_code: 'WESTGB2L' };
      expect(fromAirwallex(beneficiary({ ...british, iban: 'GB82 WEST 1234 5698 7654 32' }))).toEqual([{ account: 'GB82 WEST 1234 5698 7654 32', bank: 'WESTGB2L' }]);
      expect(fromAirwallex(beneficiary({ ...british, account_number: 'GB82WEST12345698765432' }))).toEqual([{ account: 'GB82WEST12345698765432', bank: 'WESTGB2L' }]);
    });
    it('says no whenever it is not plain which account it is', async () => {
      const { checkAirwallex, checkPayee } = await load();
      const iban = 'GB82 WEST 1234 5698 7654 32', british = { bank_country_code: 'GB', iban };
      const whole = beneficiary(good).beneficiary;
      const swift = { transfer_methods: ['SWIFT'] };
      const cyclic: any = beneficiary(good);
      cyclic.nickname = cyclic;
      const unclear: Record<string, unknown> = {
        nothing: null, empty: {}, 'only an id': { beneficiary_id: 'some-id' }, 'no account': beneficiary({}), 'no code': beneficiary({ account_number: account }),
        'both kinds of account': beneficiary({ ...good, iban }), 'a second code': beneficiary({ ...good, account_routing_value2: '123' }), 'a second code as a number': beneficiary({ ...good, account_routing_value2: 11000015 }),
        'no way': beneficiary(good, { transfer_methods: undefined }), 'an empty way': beneficiary(good, { transfer_methods: [] }), 'a way without its code': beneficiary(good, swift), 'another way': beneficiary(good, { transfer_methods: ['OTHER'] }),
        'two ways that disagree': beneficiary(good, { transfer_method: 'SWIFT' }), 'a saved beneficiary beside it': beneficiary(good, { beneficiary_id: 'thief' }),
        'a stablecoin wallet': { beneficiary: { ...whole, type: 'STABLECOIN_WALLET' }, transfer_methods: ['LOCAL'] },
        'a wallet beside it': { beneficiary: { ...whole, digital_wallet: { id_value: 'thief' } }, transfer_methods: ['LOCAL'] }, 'a card beside it': { beneficiary: { ...whole, type: undefined, card: { token: 'thief' } }, transfer_methods: ['LOCAL'] },
        'another account in the additions': { beneficiary: { ...whole, additional_info: { recipient_account_id: 'thief' } }, transfer_methods: ['LOCAL'] },
        'a number as an account': beneficiary({ ...british, account_number: 999888777, account_routing_value1: '011000015' }), 'a list as an IBAN': beneficiary({ ...good, iban: [iban] }), 'an empty IBAN': beneficiary({ ...good, iban: '' }),
        'a bank in between': beneficiary({ ...good, intermediary_bank_swift_code: 'THIEUS33' }), 'a saved account': beneficiary({ ...good, fingerprint: 'thief' }), 'a branch': beneficiary({ ...good, bank_branch: '999' }), 'an account in the address': { beneficiary: { ...whole, address: { city: 'Boston', account_number: thief } }, transfer_methods: ['LOCAL'] }, 'a name in capitals': beneficiary({ ...good, Account_Number: thief }),
        'an IBAN with a code from elsewhere': beneficiary({ ...british, swift_code: 'THIEFR21' }, swift), 'an IBAN with another bank': beneficiary({ ...british, swift_code: 'THIEGB2L' }, swift), 'an IBAN with a routing code': beneficiary({ ...british, account_routing_type1: 'aba', account_routing_value1: bank }),
        'an IBAN from elsewhere': beneficiary({ ...british, bank_country_code: 'NG' }), 'an IBAN another way': beneficiary(british, { transfer_methods: ['OTHER'] }), 'an IBAN as an account with a routing code': beneficiary({ bank_country_code: 'GB', account_number: iban, account_routing_type1: 'sort_code', account_routing_value1: '123456' }),
        'an account as an IBAN': beneficiary({ iban: account, swift_code: 'ARDNUS33' }, swift),
        'another kind of code': beneficiary({ ...good, account_routing_type1: 'bsb', bank_country_code: 'AU' }), 'another country': beneficiary({ ...good, bank_country_code: 'AU' }), 'no country': beneficiary({ ...good, bank_country_code: undefined }), 'a country that is none': beneficiary({ ...good, account_routing_type1: 'zzz', bank_country_code: 'nowhere' }), 'no kind of code': beneficiary({ ...good, account_routing_type1: undefined }),
        'a routing number as a SWIFT code': beneficiary({ account_number: account, swift_code: bank }, swift),
        'signs in the number': beneficiary({ ...good, account_number: '000/123,456:789#' }), 'a new line in the number': beneficiary({ ...good, account_number: '000123\n456789' }), 'other digits': beneficiary({ ...good, account_number: '０００123456789' }),
        'itself inside': cyclic,
      };
      for (const [name, body] of Object.entries(unclear)) expect(await checkAirwallex(company, body, options()), name).toMatchObject({ pay: false, says: 'unknown' });
      for (const given of [{ account: iban, bank: 'THIEFR21' }, { account: iban, bank: 'THIEGB2L' }, { account: '０００123456789', bank }, { account, bank: `${bank}\n` }]) expect(await checkPayee(company, given, options())).toMatchObject({ pay: false, says: 'unknown' });
      for (const given of [[], {}, { account: 5 }, { account, bank: 5 }, { account }, null]) expect(await checkPayee(company, given, options())).toMatchObject({ pay: false, says: 'unknown' });
      for (const from of ['', undefined, 'not a web address']) expect(await checkPayee(from, { account, bank }, options())).toMatchObject({ pay: false, says: 'unknown' });
    });
    it('says no to a new account until someone called, and when nobody answers or our server lies', async () => {
      const { checkPayee } = await load();
      cameIn = new Date().toISOString();
      const fresh = await checkPayee(company, { account, bank }, options());
      expect(fresh).toMatchObject({ pay: false, says: 'clears' });
      expect(fresh.look.join(' ')).toContain('This bank account came in 0 days ago');
      expect(await checkPayee(company, { account, bank }, { ...options(), allowNew: true })).toMatchObject({ pay: true });
      expect(await checkPayee(company, { account: thief, bank }, { ...options(), allowNew: true })).toMatchObject({ pay: false });
      cameIn = long;
      lie = [];
      expect(await checkPayee(company, { account, bank }, options())).toMatchObject({ pay: false, says: 'unknown' });
      lie = null;
      expect(await checkPayee(company, { account, bank }, { server: 'http://127.0.0.1:9' })).toMatchObject({ pay: false, says: 'unknown' });
      expect(await checkPayee('nobody.example', { account, bank }, options())).toMatchObject({ pay: false });
    });
    it('never throws, and says no when the request changes on the way', async () => {
      const { checkAirwallex, checkPayee } = await load();
      const trap = { get allowNew() { throw new Error('a trap'); } };
      const nobody = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('no network'));
      try {
        for (const each of [null, trap]) {
          expect(await checkPayee(company, { account, bank }, each)).toMatchObject({ pay: false, says: 'unknown' });
          expect(await checkAirwallex(company, beneficiary(good), each)).toMatchObject({ pay: false, says: 'unknown' });
        }
      } finally { nobody.mockRestore(); }
      const body = beneficiary(good);
      const asked = checkAirwallex(company, body, options());
      body.beneficiary.bank_details = { ...body.beneficiary.bank_details, account_number: thief } as typeof body.beneficiary.bank_details;
      expect(await asked).toMatchObject({ pay: false, says: 'unknown', why: expect.stringContaining('was changed while we checked it') });
    }, 60_000);
    it('takes no setting of the computer for an answer', async () => {
      const { checkPayee } = await load();
      process.env.EMILIA_SERVER = address;
      const nobody = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('no network'));
      try {
        expect(await checkPayee(company, { account, bank })).toMatchObject({ pay: false, says: 'unknown' });
        expect(nobody.mock.calls.map(([to]) => to)).toEqual(['https://www.emiliaprotocol.ai/api/v1/clearing/check']);
      } finally { nobody.mockRestore(); delete process.env.EMILIA_SERVER; }
    });
    it('tells of everything that is new, and does not take an unknown date for a new one', async () => {
      const { checkPayee } = await load();
      cameIn = new Date().toISOString();
      const two = await checkPayee(company, [{ account, bank }, { account, bank: 'ARDNUS33' }], { ...options(), allowNew: true });
      expect(two).toMatchObject({ pay: false, says: 'does_not_clear' });
      expect(two.look.join(' ')).toContain('This bank account came in 0 days ago');
      cameIn = 'some day';
      expect(await checkPayee(company, { account, bank }, { ...options(), allowNew: true })).toMatchObject({ pay: false, says: 'clears' });
      cameIn = long;
    }, 60_000);
    it('follows no other address, does not wait in line, and stops when the clocks do not agree', async () => {
      const { checkPayee } = await load();
      const other: Server = createServer((request, response) => {
        const head = { 'content-type': 'application/json' };
        if (how === 'elsewhere') response.writeHead(307, { location: `${address}${request.url}` }).end();
        else if (how === 'busy') response.writeHead(429, { ...head, 'retry-after': '60' }).end('{}');
      });
      let how = 'elsewhere';
      await new Promise<void>((resolve) => other.listen(0, '127.0.0.1', resolve));
      const server = `http://127.0.0.1:${(other.address() as { port: number }).port}`;
      try {
        expect(await checkPayee(company, { account, bank }, { server })).toMatchObject({ pay: false, why: expect.stringContaining('sends us to another address') });
        how = 'busy';
        expect(await checkPayee(company, { account, bank }, { server })).toMatchObject({ pay: false, why: expect.stringContaining('Too many tries') });
        skew = 2 * 3_600_000;
        expect(await checkPayee(company, { account, bank }, options())).toMatchObject({ pay: false, says: 'unknown', why: expect.stringContaining('clock is 120 minutes off') });
      } finally { skew = 0; other.close(); }
    }, 20_000);
  });

  it('is not sure when the clock of this computer is days off', async () => {
    skew = 3 * 86_400_000;
    expect(await tool(['check', company, '91', '6', 'USD', '02138', '--allow-new'])).toMatchObject({ code: 2, out: expect.stringContaining("This computer's clock is 3 days off. Set it, then check again.") });
    skew = 0;
  }, 30_000);

  it('refuses what it does not know', async () => {
    for (const args of [['nonsense'], ['put', 'orders.csv', '--frce'], ['check', company, '1', '2', 'USD', '--yes'], ['key', company, '--limit', '5 USD']]) {
      expect((await tool(args)).code, args.join(' ')).toBe(2);
    }
  }, 30_000);
});
