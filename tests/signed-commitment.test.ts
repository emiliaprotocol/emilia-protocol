// SPDX-License-Identifier: Apache-2.0
/**
 * A request that a company signs itself, checked without this service: the
 * format, the company's own signer, and the checker copied out of the
 * repository, with a DNS server on this machine and nothing else.
 */
import { execFile } from 'node:child_process';
import dgram from 'node:dgram';
import { cp, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { SignJWT, importJWK } from 'jose';
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { companyKeys, fromBase64url, keyRecord, newCompanyKey, readCommitment, readRecord, signCommitment, signedText, toBase64url, WHY } from '../lib/exchange/commitment.js';
import { typedMoney } from '../lib/exchange/details.js';
import { openKey, sealKey } from '../lib/exchange/key-file.js';
import { createSigner, Refused } from '../examples/signed-orders/signer.mjs';

const usd = (amount: string) => ({ amount, currency: 'USD' });
const FIELDS = { items: { type: 'text', label: 'Items' }, deliver_to: { type: 'text', label: 'Deliver to' } } as const;
const DETAILS = { items: '40 × oak chair', deliver_to: '1 Quay Street, Boston' };
let acme: { key: string; secret: string };
let other: { key: string; secret: string };
beforeAll(async () => { [acme, other] = await Promise.all([newCompanyKey(), newCompanyKey()]); });

const line = (over: object = {}) => keyRecord('acme.com', { key: acme.key, ...over }).value;
const sign = (over: Record<string, any> = {}) => signCommitment({ ...acme, from: 'acme.com', to: 'borealis.com', action: 'order.place', job: 'PO-7', fields: FIELDS, details: DETAILS, total: usd('1200'), by: { person: 'Dana Reyes' }, holdDays: 7, ...over } as any);
const read = (signed: string, over: Record<string, any> = {}) => readCommitment(signed, { from: 'acme.com', to: 'borealis.com', records: [line()], ...over });
const why = async (signed: string, over: Record<string, any> = {}) => { const r = await read(signed, over); return r.ok ? 'ok' : r.why; };
/** Signs whatever it is given, the way a careless or dishonest signer would. */
async function raw(payload: string, header = JSON.stringify({ alg: 'EdDSA', typ: 'emilia-commitment+jwt', kid: acme.key })) {
  const body = [header, payload].map((part) => toBase64url(new TextEncoder().encode(part))).join('.');
  const key = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', x: acme.key, d: acme.secret }, 'Ed25519', false, ['sign']);
  return `${body}.${toBase64url(new Uint8Array(await crypto.subtle.sign('Ed25519', key, new TextEncoder().encode(body))))}`;
}
const payloadOf = (signed: string) => new TextDecoder().decode(fromBase64url(signed.split('.')[1]));

describe('a request a company signs itself', () => {
  it('says who, what, how much and until when, and needs only the text and the DNS line to check', async () => {
    const at = Date.parse('2027-01-10T09:00:00Z');
    const result = await read(await sign({ approvedBy: 'Kim Osei', now: () => at }), { now: () => at });
    expect(result).toEqual({ ok: true, commitment: {
      from: 'acme.com', to: 'borealis.com', action: 'order.place', job: 'PO-7', of: null, fields: FIELDS, details: DETAILS, total: usd('1200'), by: { person: 'Dana Reyes' }, approvedBy: 'Kim Osei',
      says: 'acme.com to borealis.com, number PO-7, signed 2027-01-10 09:00 UTC. We place this order. It may cost us at most 1200 USD. We will not change it or take it back before 2027-01-17 09:00 UTC. If you accept it by then, it binds us.',
      signedAt: at, heldUntil: at + 7 * 86_400_000, key: acme.key } });
  });
  it('is the same for a person and for an AI agent, and says which it was', async () => {
    expect(await read(await sign({ by: { person: 'Dana Reyes', agent: 'Buying agent' } }))).toMatchObject({ ok: true, commitment: { by: { person: 'Dana Reyes', agent: 'Buying agent' } } });
  });
  it('works for requests that spend nothing', async () => {
    const bank = { action: 'supplier.bank_account.change', job: 'BANK-1', total: undefined, fields: { iban: { type: 'text', label: 'IBAN' } }, details: { iban: 'DE00 0000' } };
    expect(await read(await sign(bank))).toMatchObject({ ok: true, commitment: { total: null, says: expect.stringContaining('Pay us into this bank account from now on.') } });
    await expect(sign({ ...bank, by: { person: 'Dana Reyes', agent: 'Buying agent' } })).rejects.toThrow('by'); // Never by an agent.
    await expect(sign({ ...bank, total: usd('1') })).rejects.toThrow('total');
  });
  it('says which order it changes or cancels, and only a person can change one', async () => {
    const change = { action: 'order.change', job: 'CH-1', of: 'PO-7' };
    expect(await read(await sign(change))).toMatchObject({ ok: true, commitment: { of: 'PO-7', says: expect.stringContaining('We change our order PO-7 to what is written here. If we signed two changes, the newer one counts.') } });
    expect(await read(await sign({ ...change, action: 'order.cancel', total: undefined, by: { person: 'Dana Reyes', agent: 'Buying agent' } }))).toMatchObject({ ok: true, commitment: { of: 'PO-7', says: expect.stringContaining('We cancel our order PO-7.') } });
    await expect(sign({ ...change, by: { person: 'Dana Reyes', agent: 'Buying agent' } })).rejects.toThrow('by');
    for (const of of [undefined, 'PO 7', '$&']) await expect(sign({ ...change, of })).rejects.toThrow('Look at: of');
    await expect(sign({ of: 'PO-6' })).rejects.toThrow('Look at: of');
  });
  it('holds no amount that can be read in two ways', async () => {
    const price = (amount: string, currency = 'USD') => ({ fields: { ...FIELDS, price: { type: 'money', label: 'Price' } }, details: { ...DETAILS, price: { amount, currency } } });
    for (const total of ['999.000', '1.200', '0', '0.00']) await expect(sign({ total: usd(total) }), total).rejects.toThrow('Look at: total');
    await expect(sign(price('4.500'))).rejects.toThrow('Look at: price');
    for (const over of [{ total: { amount: '999.000', currency: 'KWD' } }, price('0.125'), price('4.5000'), price('0')]) expect(await why(await sign(over))).toBe('ok');
    expect(['1200', '1,200', '1,200.50', ' 1200.5 ', '12,345,678'].map((typed) => typedMoney(typed, 'usd')?.amount)).toEqual(['1200', '1200', '1200.50', '1200.5', '12345678']);
    for (const typed of ['1200,50', '1.200', '1.200,50', '12,00', '1,2000', ',1', '0', '0.00', '', '-5', '1e3', '5 000']) expect(typedMoney(typed, 'USD'), typed).toBeNull();
    expect(typedMoney('5', 'US')).toBeNull();
  });
  it('survives what an email does to its lines', async () => {
    const signed = await sign();
    expect(await why(signedText(`  ${signed.replace(/(.{60})/g, '$1\r\n')}\n`))).toBe('ok');
    expect(await why(signedText(signed.replace(/(.{60})/g, '$1\n\n')))).toBe('ok');
    expect(await why(signedText(`${signed}\n\n${signed}\n`))).toBe('ok'); // A proof has our record under it.
  });

  it('is refused when it came from, or was meant for, somebody else', async () => {
    const signed = await sign();
    expect(await why(signed, { from: 'acme-orders.com' })).toBe('other_company');
    expect(await why(signed, { to: 'arden.com' })).toBe('not_for_you');
    expect(await why(signed, { records: [] })).toBe('no_key');
    expect(await why(signed, { records: ['v=spf1 -all', 'emilia-orders=all'] })).toBe('no_key');
    expect(await why(signed, { records: [`emilia-key=${other.key}`] })).toBe('not_signed'); // The key was replaced, or it is false.
    expect(await why(await sign({ ...other, key: acme.key }).catch(async () => (await sign(other)).replace(/^[^.]+/, signed.split('.')[0])))).toBe('not_signed');
  });
  it('is refused when one letter was changed', async () => {
    const signed = await sign();
    const [header, , signature] = signed.split('.');
    const changed = payloadOf(signed).replaceAll('1200', '9200');
    expect(await why([header, toBase64url(new TextEncoder().encode(changed)), signature].join('.'))).toBe('not_signed');
    expect(await why(`${signed.slice(0, -3)}AAA`)).not.toBe('ok');
    for (const junk of ['', 'a.b.c', signed.split('.').slice(0, 2).join('.'), `${signed}.x`, 'x'.repeat(20_000)]) expect(await why(junk)).toBe('not_readable');
  });
  it('is refused when it holds something the reader would not see, or could read in two ways', async () => {
    const good = payloadOf(await sign());
    expect(await why(await raw(good))).toBe('ok');
    const bad = {
      'two totals': good.replace('"total":', '"total":{"amount":"1","currency":"USD"},"total":'),
      'spaces': good.replace('{', '{ '),
      'something unknown': good.replace('{', '{"only_if":"paid first",'),
      'words that say something else': good.replace('at most 1200 USD', 'at most 9200 USD'),
      'no name for a detail': good.replace('"details":{', '"details":{"extra":"x",'),
      'hidden characters': good.replace('oak chair', 'oak\\u202Echair'),
      'no total': good.replace(/"total":\{[^}]*\},/, ''),
      'a kind of request we do not know': good.replace('order.place', 'order.pay'),
      'a time that does not exist': good.replace(/"iat":\d+/, '"iat":9007199254000000').replace(/"exp":\d+/, '"exp":9007199254000001'),
      'a prototype': good.replace('{', '{"__proto__":{"a":1},'),
    };
    for (const [name, payload] of Object.entries(bad)) {
      expect(payload, name).not.toBe(good);
      expect(await why(await raw(payload)), name).toBe('not_readable');
    }
    for (const header of [{ alg: 'none', typ: 'emilia-commitment+jwt', kid: acme.key }, { alg: 'EdDSA', typ: 'JWT', kid: acme.key }, { alg: 'EdDSA', typ: 'emilia-commitment+jwt', kid: acme.key, crit: ['x'] }, { alg: 'EdDSA', typ: 'emilia-commitment+jwt' }]) {
      expect(await why(await raw(good, JSON.stringify(header)))).toMatch(/^not_(readable|signed)$/);
    }
    expect(await why(await raw(good, 'null'))).toBe('not_readable');
  });
  it('runs out, and is held open for no longer than the law allows', async () => {
    const signed = await sign({ holdDays: 1 });
    expect(await why(signed, { now: () => Date.now() + 86_400_000 })).toBe('over');
    expect(await why(signed, { now: () => Date.now() - 3_600_000 })).toBe('from_the_future');
    for (const holdDays of [61, 0, -1, NaN]) await expect(sign({ holdDays })).rejects.toThrow('held until');
  });
  it('cannot be signed when a part is wrong', async () => {
    for (const [over, part] of [[{ to: 'acme.com' }, 'to'], [{ to: 'nonsense' }, 'to'], [{ job: 'PO 7' }, 'job'], [{ action: 'pay' }, 'action'], [{ total: undefined }, 'total'], [{ total: { amount: '-1', currency: 'USD' } }, 'total'], [{ details: { items: 'x' } }, 'deliver_to'], [{ by: { person: '' } }, 'by'], [{ by: { person: 'Dana', role: 'x' } }, 'by']] as const) {
      await expect(sign(over), part).rejects.toThrow(`Look at: ${part}`);
    }
  });
  it('has words for every reason', () => { for (const text of Object.values(WHY)) expect(text).toMatch(/\.$/); });
});

describe('what a company says about its own key', () => {
  it('limits who may use it and for how much, and the reader holds the company to that', async () => {
    const [person, agent] = [await sign(), await sign({ by: { person: 'Dana Reyes', agent: 'Buying agent' } })];
    expect(line({ by: 'agents', max: usd('1000') })).toBe(`emilia-key=${acme.key};by=agents;max=1000USD`);
    const under = async (signed: string, ...records: string[]) => why(signed, { records });
    expect(await under(agent, line({ by: 'agents' }))).toBe('ok');
    expect(await under(person, line({ by: 'agents' }))).toBe('not_allowed'); // An agent cannot pass for a person.
    expect(await under(agent, line({ by: 'people' }))).toBe('not_allowed');
    expect(await under(person, line({ max: usd('1200') }))).toBe('ok');
    expect(await under(person, line({ max: usd('1199.99') }))).toBe('not_allowed');
    expect(await under(person, line({ max: { amount: '5000', currency: 'EUR' } }))).toBe('not_allowed');
    expect(await under(person, line(), line({ max: usd('10') }))).toBe('not_allowed'); // Both lines count.
    expect(await under(person, `emilia-key=${other.key};max=1USD`, line())).toBe('ok');
    const bank = await sign({ action: 'supplier.bank_account.change', total: undefined });
    expect(await under(bank, line({ max: usd('5000') }))).toBe('not_allowed'); // A key for spending is for nothing else.
    // Every amount in it has to be within the limit, whatever the signer called it.
    const hidden = async (amount: string, currency = 'USD') => sign({ total: usd('900'), fields: { ...FIELDS, all: { type: 'money', label: 'The whole price' } }, details: { ...DETAILS, all: { amount, currency } } });
    expect(await under(await hidden('900'), line({ max: usd('1000') }))).toBe('ok');
    for (const more of [await hidden('90000'), await hidden('900', 'EUR')]) expect(await under(more, line({ max: usd('1000') }))).toBe('not_allowed');
  });
  it('is never read past something unknown', async () => {
    for (const tail of [' max=1USD', ',max=1USD', '.', ' x', ';max=1.000USD', ';until=2027-01-01', ';max=lots', ';max=', ';by=robots', ';by=people;by=agents', ';max=5000USD=1', ';x']) {
      expect(companyKeys([`emilia-key=${acme.key}${tail}`])).toMatchObject([{ understood: false }]);
      expect(await why(await sign(), { records: [`emilia-key=${acme.key}${tail}`] }), tail).toBe('not_allowed');
    }
    expect(companyKeys(['emilia-key=short', 'emilia-keys=x', `x emilia-key=${acme.key}`])).toEqual([]);
    expect(await why(await sign(), { records: [`emilia-key=${acme.key}; by=people; max=5000 USD`] })).toBe('ok');
  });
});

describe('the record of an acceptance', () => {
  it('still proves the request after the company replaced its key', async () => {
    const emilia = await newCompanyKey();
    const at = Math.floor(Date.now() / 1000) - 400 * 86400;
    const commitment = await sign({ now: () => at * 1000 });
    const seal = async (over = {}, by = emilia) => new SignJWT({ from: { company: 'acme.com' }, commitment, company_key: acme.key, key_lines: [line()], key_seen_at: at + 60, reported_at: at + 61, typed_name: 'Sam Ortiz', ...over })
      .setProtectedHeader({ typ: 'emilia-record+jwt', alg: 'EdDSA', kid: 'x' }).setSubject('c-1').sign(await importJWK({ kty: 'OKP', crv: 'Ed25519', x: by.key, d: by.secret }, 'EdDSA'));
    const prove = (record: string, from = 'acme.com') => readRecord(record, { from, emiliaKey: emilia.key });
    expect(await why(commitment, { records: [`emilia-key=${other.key}`] })).toBe('not_signed');
    expect(await prove(await seal())).toMatchObject({ commitment: { job: 'PO-7' }, keySeenAt: (at + 60) * 1000, accepted: { typedName: 'Sam Ortiz', confirmation: 'c-1', freedAt: null } });
    expect(await prove(await seal({ released_at: at + 90 }))).toMatchObject({ accepted: { freedAt: (at + 90) * 1000 } });
    expect(await readRecord(await seal(), { from: 'acme.com', to: 'borealis.com', emiliaKey: emilia.key })).not.toBeNull();
    expect(await readRecord(await seal(), { from: 'acme.com', to: 'arden.com', emiliaKey: emilia.key })).toBeNull();
    expect(await prove(await seal(), 'arden.com')).toBeNull();
    expect(await prove(await seal({}, other))).toBeNull(); // Not our signature.
    expect(await prove(await seal({ key_lines: [`emilia-key=${other.key}`] }))).toBeNull(); // Not their signature.
    // We saw the key in another company's domain, or do not say where, or that domain did not allow this.
    for (const from of [{ company: 'evil.com' }, 'acme.com', undefined]) expect(await prove(await seal({ from }))).toBeNull();
    for (const lines of [[line({ max: usd('1000') })], [line({ by: 'agents' })], [line(), line({ max: usd('1') })], [`${line()};until=x`], [], undefined, line(), [7]]) expect(await prove(await seal({ key_lines: lines }))).toBeNull();
    expect(await prove(await seal({ key_seen_at: at + 8 * 86400 }))).toBeNull(); // Accepted after it had run out.
    expect(await prove(commitment)).toBeNull();
  });
});

describe('the key file', () => {
  it('opens only with its passphrase, and only unchanged', async () => {
    const file = await sealKey({ company: 'acme.com', ...acme }, 'correct horse battery');
    expect(file).not.toContain(acme.secret);
    expect(await openKey(file, 'correct horse battery')).toEqual({ company: 'acme.com', ...acme });
    await expect(openKey(file, 'correct horse')).rejects.toThrow('passphrase');
    await expect(openKey(file.replaceAll('acme.com', 'evil.com'), 'correct horse battery')).rejects.toThrow('passphrase');
    await expect(openKey('{}', 'x')).rejects.toThrow('not a company key file');
    await expect(sealKey({ company: 'acme.com', ...acme }, 'short')).rejects.toThrow('12');
  }, 20_000);
});

describe('the company’s own signer', () => {
  let folder: string;
  beforeEach(async () => { folder = await mkdtemp(join(tmpdir(), 'signer-')); });
  afterEach(() => rm(folder, { recursive: true }));
  const may = {
    dana: { name: 'Dana Reyes', actions: ['order.place', 'quote.accept'], max: usd('5000'), approves: usd('2000') },
    kim: { name: 'Kim Osei', actions: [], approves: usd('50000') },
    bot: { name: 'Buying agent', agentOf: 'dana', actions: ['order.place'], max: usd('1000') },
    loose: { name: 'Loose agent', agentOf: 'nobody', actions: ['order.place'], max: usd('1000') },
  };
  const order = { by: 'dana', to: 'borealis.com', action: 'order.place', job: 'PO-7', fields: FIELDS, details: DETAILS, total: usd('900') };
  const signer = (over: Record<string, any> = {}) => createSigner({ company: 'acme.com', keys: { people: acme, agents: other }, may, used: join(folder, 'used'), stillHere: async () => true, ...over } as any);
  const records = () => [line({ by: 'people' }), keyRecord('acme.com', { key: other.key, by: 'agents', max: usd('1000') }).value];

  it('signs for people and agents with their own keys, by the company’s rules', async () => {
    const commit = signer();
    expect(await read(await commit(order), { records: records() })).toMatchObject({ ok: true, commitment: { by: { person: 'Dana Reyes' }, approvedBy: null } });
    expect(await read(await commit({ ...order, by: 'bot', job: 'PO-8' }), { records: records() })).toMatchObject({ ok: true, commitment: { by: { person: 'Dana Reyes', agent: 'Buying agent' } } });
    expect(await read(await commit({ ...order, job: 'PO-9', total: usd('9000'), approvedBy: 'kim' }), { records: records() })).toMatchObject({ ok: true, commitment: { approvedBy: 'Kim Osei' } });
  });
  it('refuses what the rules do not allow', async () => {
    const commit = signer();
    const no = [{ by: 'mallory' }, { by: 'toString' }, { by: 'loose' }, { by: 'kim' }, { by: 'bot', action: 'quote.accept' }, { total: usd('9000') }, { total: usd('9000'), approvedBy: 'dana' }, { total: usd('90000'), approvedBy: 'kim' },
      { total: usd('9000'), approvedBy: 'bot' }, { by: 'bot', total: usd('1001') }, { by: 'bot', total: usd('2001'), approvedBy: 'dana' }, { total: { amount: '1', currency: 'EUR' } },
      { total: usd('900'), fields: { ...FIELDS, all: { type: 'money', label: 'The whole price' } }, details: { ...DETAILS, all: usd('90000') } }];
    for (const over of no) await expect(commit({ ...order, ...over }), JSON.stringify(over)).rejects.toThrow(Refused);
    await expect(signer({ stillHere: async (who: string) => who !== 'dana' })({ ...order, by: 'bot' })).rejects.toThrow('no longer works');
    await expect(signer({ stillHere: async () => { throw new Error('directory is down'); } })(order)).rejects.toThrow('directory is down');
    await expect(signer({ keys: { people: acme } })({ ...order, by: 'bot' })).rejects.toThrow('no key');
    // A word it does not know may be a condition. It does not sign as if that were not there.
    for (const more of [{ holdDay: 1 }, { approved_by: 'The CFO' }, { note: 'cancel if late' }]) await expect(commit({ ...order, ...more } as any)).rejects.toThrow('nothing was signed');
    expect(await readdir(folder)).toEqual([]); // Nothing was used up.
    expect(await why(await commit({ ...order, by: 'bot', total: usd('1500'), approvedBy: 'dana' }), { records: [keyRecord('acme.com', { key: other.key, by: 'agents' }).value] })).toBe('ok');
  });
  it('signs one number once, also when two ask at the same time and after a restart', async () => {
    const [a, b] = [signer(), signer()];
    const [same1, same2] = await Promise.all([a(order), b(order)]);
    expect(same1).toBe(same2);
    expect(await signer()(order)).toBe(same1);
    for (const over of [{ to: 'arden.com' }, { job: 'po-7', to: 'arden.com' }, { total: usd('901') }, { action: 'quote.accept' }]) await expect(signer()({ ...order, ...over })).rejects.toThrow('already used');
    const race = await Promise.allSettled(['x.com', 'y.com', 'z.com', 'w.com'].map((to) => signer()({ ...order, job: 'PO-R', to })));
    expect(race.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect((await readdir(join(folder, 'used'))).filter((name) => !name.endsWith('.json'))).toEqual([]);
  });
});

describe('with EMILIA gone', () => {
  let folder: string; let server: dgram.Socket; let address: string; let answers: string[] | null;
  /** The smallest DNS server that can answer one TXT question. */
  beforeAll(async () => {
    server = dgram.createSocket('udp4');
    server.on('message', (question, from) => {
      const end = question.indexOf(0, 12) + 5;
      const head = Buffer.from(question.subarray(0, 12));
      head.writeUInt16BE(answers === null ? 0x8182 : 0x8180, 2); head.writeUInt16BE(answers?.length ?? 0, 6); head.writeUInt32BE(0, 8);
      const rows = (answers ?? []).map((text) => {
        const pieces = text.match(/.{1,40}/g)!.map((piece) => Buffer.concat([Buffer.from([piece.length]), Buffer.from(piece)]));
        const data = Buffer.concat(pieces);
        const row = Buffer.alloc(12); row.writeUInt16BE(0xc00c, 0); row.writeUInt16BE(16, 2); row.writeUInt16BE(1, 4); row.writeUInt32BE(60, 6); row.writeUInt16BE(data.length, 10);
        return Buffer.concat([row, data]);
      });
      server.send(Buffer.concat([head, question.subarray(12, end), ...rows]), from.port, from.address);
    });
    await new Promise<void>((done) => { server.bind(0, '127.0.0.1', done); });
    address = `127.0.0.1:${server.address().port}`;
    // Only this folder, somewhere else, as a supplier would keep it.
    folder = await mkdtemp(join(tmpdir(), 'without-emilia-'));
    await cp(new URL('../examples/signed-orders/', import.meta.url), folder, { recursive: true });
    return async () => { server.close(); await rm(folder, { recursive: true }); };
  });
  const run = async (args: string[], env = {}) => {
    try { return { code: 0, out: (await promisify(execFile)(process.execPath, args, { cwd: folder, env: { PATH: process.env.PATH, ...env } })).stdout }; } catch (error: any) { return { code: error.code, out: `${error.stdout}${error.stderr}` }; }
  };

  it('a person signs an order on the command line and the supplier checks it, with DNS alone', async () => {
    const env = { EMILIA_KEY_PASSPHRASE: 'correct horse battery' };
    const made = await run(['sign.mjs', 'key', 'acme.com', '--for', 'people', '--max', '5000USD'], env);
    expect(made.code).toBe(0);
    answers = ['v=other', /emilia-key=\S+/.exec(made.out)![0]];
    await writeFile(join(folder, 'rules.json'), JSON.stringify({ company: 'acme.com', used: 'used', may: { 'dana@acme.com': { name: 'Dana Reyes', actions: ['order.place'], max: usd('5000') } } }));
    await writeFile(join(folder, 'order.json'), JSON.stringify({ to: 'borealis.com', action: 'order.place', job: 'PO-7', fields: FIELDS, details: DETAILS, total: usd('1200') }));
    // It does not go on when something was typed that it does not know, or that it cannot check.
    expect(await run(['sign.mjs', 'key', 'acme.com', 'agents'], env)).toMatchObject({ code: 1, out: expect.stringContaining('Nothing was made') });
    for (const max of ['5.000USD', '5000,50USD', '0USD', '5000']) expect((await run(['sign.mjs', 'key', 'acme.com', '--for', 'agents', '--max', max], env)).code, max).toBe(1);
    expect((await readdir(folder)).filter((file) => file.includes('-key-'))).toEqual(['acme.com-key-people.json']);
    const order = JSON.parse(await readFile(join(folder, 'order.json'), 'utf8'));
    for (const claim of [{ by: 'dana@acme.com' }, { approvedBy: 'kim@acme.com' }]) {
      await writeFile(join(folder, 'claims.json'), JSON.stringify({ ...order, ...claim }));
      expect(await run(['sign.mjs', 'request', 'claims.json', '--by', 'dana@acme.com'], env)).toMatchObject({ code: 1, out: expect.stringContaining('out of claims.json') });
    }
    expect((await run(['sign.mjs', 'request', 'order.json'], env)).code).toBe(1);
    for (const stray of [['request', 'order.json', '--by', 'dana@acme.com', '--max', '100USD'], ['key', 'acme.com', '--by', 'dana@acme.com']]) expect(await run(['sign.mjs', ...stray], env)).toMatchObject({ code: 1, out: expect.stringContaining('Nothing was made') });
    expect((await run(['sign.mjs', 'request', 'order.json', '--by', 'dana@acme.com'], env)).out).toContain('PO-7-acme.com.txt');

    const check = (from = 'acme.com', me = 'borealis.com') => run(['check.mjs', 'PO-7-acme.com.txt', '--from', from, '--me', me, '--dns', address]);
    expect(await check()).toMatchObject({ code: 0, out: expect.stringMatching(/^YES\. acme\.com to borealis\.com, number PO-7, signed [^.]+\. We place this order\./) });
    expect(await check('acme.com', 'arden.com')).toMatchObject({ code: 1, out: expect.stringMatching(/^NO\. This was signed for another company/) });
    expect((await check('acme-orders.com')).code).toBe(1);
    answers = [];
    expect(await check()).toMatchObject({ code: 1, out: expect.stringContaining('does not show any key') });
    answers = null; // DNS is down. That is not a no, and certainly not a yes.
    expect(await check()).toMatchObject({ code: 2, out: expect.stringMatching(/^UNKNOWN/) });
    expect((await run(['check.mjs', 'PO-7-acme.com.txt'])).code).toBe(2);
    const { check: own } = await import(join(folder, 'check.mjs'));
    await expect(own('x', { from: 'acme.com', server: address })).rejects.toThrow('Say who you are');
  }, 30_000);
  it('needs nothing from this repository, and says where it is from', async () => {
    for (const name of (await readdir(folder)).filter((file) => file.endsWith('.mjs'))) {
      const text = await readFile(join(folder, name), 'utf8');
      for (const [, from] of text.matchAll(/^import .* from '([^']+)'/gm)) expect(from, name).toMatch(/^(node:|\.\/[a-z]+\.mjs$)/);
      expect(text, name).not.toMatch(/emiliaprotocol\.ai/);
    }
    await promisify(execFile)(process.execPath, [new URL('../scripts/build-signed-orders.mjs', import.meta.url).pathname, '--check']);
    const page = await readFile(new URL('../public/check-signed-order.html', import.meta.url), 'utf8');
    expect([...page.matchAll(/https:\/\/[a-z.-]+/g)].map(([host]) => host).filter((h, i, all) => all.indexOf(h) === i).sort()).toEqual(['https://cloudflare-dns.com', 'https://dns.google']);
  });
});
