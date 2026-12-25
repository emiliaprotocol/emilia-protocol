// SPDX-License-Identifier: Apache-2.0
/**
 * Accepting a request that a company signed itself, with no account on either
 * side. Real PostgreSQL and the real routes.
 *
 * Skipped unless INTEGRATION_POSTGRES=1. See ./helpers/company-service.
 */
import crypto from 'node:crypto';
import { createLocalJWKSet, decodeJwt, jwtVerify } from 'jose';
import { afterAll, beforeAll, beforeEach, expect, it } from 'vitest';
import { BASE, closeDatabase, connect, dns, everything, fresh, openDatabase, person, post, publish, RATE_LIMITS, refusal, signUp, sql, suite, unpublish, web } from './helpers/company-service.js';
import { fingerprint, keyRecord, newCompanyKey, proofFile, readRecord, signCommitment } from '../lib/exchange/commitment.js';
import { signInstruction } from '../lib/exchange/instruction.js';

const FIELDS = { items: { type: 'text', label: 'Items' } } as const;
const DETAILS = { items: '40 × oak chair' };
const usd = (amount: string) => ({ amount, currency: 'USD' });
const exchange = (path: string, body: unknown, key?: string) => post(path, body, key, 'exchange');
let acme: { key: string; secret: string; domain: string };
let arden: string; let birch: string;
const name = (start: string) => `${start}${crypto.randomBytes(4).toString('hex')}.example`;
const sign = (over: Record<string, any> = {}) => signCommitment({ ...acme, from: acme.domain, to: arden, action: 'order.place', job: 'PO-7', fields: FIELDS, details: DETAILS, total: usd('1200'), by: { person: 'Dana Reyes' }, holdDays: 7, ...over } as any);
const accept = (commitment: string, over: Record<string, unknown> = {}) => exchange('/signed', { commitment, company: acme.domain, name: 'Sam Ortiz', ...over });
const rows = () => sql('SELECT job, state, receiver_domain, organization_id, company_key, agent, person_name, person_email, accepted_by FROM public.exchange_jobs WHERE sender_domain = $1 ORDER BY cleared_at', [acme.domain]);

suite('a request that a company signed itself', () => {
  beforeAll(() => openDatabase('ep_company_signed_test'), 60_000);
  afterAll(closeDatabase);
  beforeEach(async () => {
    fresh();
    [arden, birch] = [name('arden'), name('birch')];
    acme = { ...await newCompanyKey(), domain: name('acme') };
    const { host, value } = keyRecord(acme.domain, { key: acme.key });
    publish(host, value);
  });

  it('is accepted with no account on either side, and gives a record that holds without us', async () => {
    const commitment = await sign({ by: { person: 'Dana Reyes', agent: 'Buying agent' } });
    expect((await exchange('/signed', { commitment, company: acme.domain })).body).toEqual({ state: 'waiting' });
    expect(await rows()).toEqual([]); // Asking takes nothing.
    const { status, body } = await accept(commitment, { reference: 'SO-88' });
    expect([status, body.state, body.before]).toEqual([200, 'accepted', undefined]);
    expect(body.accepted).toMatchObject({ accepted_by: 'Sam Ortiz', reference: 'SO-88', confirmation: expect.any(String) });
    expect(await rows()).toEqual([{ job: 'PO-7', state: 'done', receiver_domain: arden, organization_id: null, company_key: acme.key, agent: 'Buying agent', person_name: 'Dana Reyes', person_email: null, accepted_by: 'Sam Ortiz' }]);

    const { keys } = await (await web('GET', '/api/v1/standing/jwks')).json();
    const { payload } = await jwtVerify(body.accepted.record, createLocalJWKSet({ keys }), { issuer: `${BASE}/api/v1/exchange`, subject: body.accepted.confirmation });
    expect(payload).toMatchObject({ job: 'PO-7', to: arden, from: { company: acme.domain }, commitment, company_key: acme.key, key_lines: [`emilia-key=${acme.key}`], outcome: 'done', reference: 'SO-88', typed_name: 'Sam Ortiz' });
    expect(payload).not.toHaveProperty('accepted_by'); // We do not know who that was.
    // The company deletes its key and we are gone. The supplier still has this.
    dns.clear();
    expect(await readRecord(body.accepted.record, { from: acme.domain, emiliaKey: keys[0].x })).toMatchObject({ commitment: { job: 'PO-7', total: usd('1200') }, accepted: { typedName: 'Sam Ortiz' } });
  });
  it('finds the same acceptance again, for whoever holds the request, also after the key is gone', async () => {
    const commitment = await sign();
    const first = await accept(commitment);
    dns.clear();
    for (const body of [{ name: 'Somebody Else' }, { name: undefined }]) {
      const again = await accept(commitment, body);
      expect(again.body).toMatchObject({ state: 'accepted', before: true, accepted: { confirmation: first.body.accepted.confirmation, accepted_by: 'Sam Ortiz' } });
    }
    // Only for the whole request, and only by the company that signed it.
    expect((await accept(`${commitment.slice(0, -4)}AAAA`)).status).toBe(409);
    expect((await accept(commitment, { company: birch })).status).toBe(409);
  });
  it('accepts one number once, also when two companies accept at the same time', async () => {
    const [one, two] = [await sign(), await sign({ to: birch, job: 'po-7' })];
    const both = await Promise.all([accept(one), accept(two)]);
    expect(both.map(({ status }) => status).sort()).toEqual([200, 409]);
    expect(refusal(both.find(({ status }) => status === 409)!)).toEqual([409, 'number_taken']);
    expect(await rows()).toHaveLength(1);
    // The same request twice at once is one acceptance.
    const same = await sign({ job: 'PO-8' });
    const twice = await Promise.all([accept(same), accept(same)]);
    expect(new Set(twice.map(({ body }) => body.accepted.confirmation)).size).toBe(1);
  });
  it('shares its numbers with orders an agent sends as a link', async () => {
    const northwind = await signUp('Northwind', acme.domain);
    const dana = person(northwind, 'dana', 'Dana Reyes');
    const connected = await connect(northwind, 'okta', [dana]);
    await connected.finish();
    const authority = (await post('/people', { directory_id: connected.id, email: dana.login, action: 'order.place' }, northwind.key)).body.authority_id;
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const { body: { agent_id: agentId } } = await exchange('/agents', { person_authority_id: authority, agent: 'Buying agent', public_key: publicKey.export({ format: 'jwk' }), person: 'never' }, northwind.key);
    const link = async (job: string) => (await exchange('/orders', { fields: FIELDS, from: acme.domain, instruction: await signInstruction({ key: privateKey.export({ format: 'jwk' }), agentId, from: acme.domain, to: birch, action: 'order.place', job, details: DETAILS, fields: FIELDS, total: usd('1200'), link: true }) })).body.page.split('#')[1];
    const take = (code: string) => exchange('/orders/answer', { link: code, company: acme.domain, answer: 'accept', name: 'Bo Lind' });
    const [a, b] = [await link('PO-7'), await link('PO-8')];
    expect((await accept(await sign())).status).toBe(200);
    expect(refusal(await take(a))).toEqual([409, 'order_taken']);
    expect((await take(b)).status).toBe(200);
    expect(refusal(await accept(await sign({ job: 'PO-8' })))).toEqual([409, 'number_taken']);
    // The buying company finds both by their number before it pays.
    const { body: { api_key: system } } = await post('/keys', { kind: 'payment_system' }, northwind.key);
    const found = await Promise.all(['PO-7', 'PO-8'].map(async (order) => (await exchange('/record', { order }, system)).body.records.map((r: string) => decodeJwt(r))));
    expect(found).toMatchObject([[{ to: arden, company_key: acme.key }], [{ to: birch, agent_key: expect.any(Object) }]]);
  });
  it('says why it does not count, and keeps nothing', async () => {
    const commitment = await sign();
    const codes = async (over: Record<string, unknown> = {}, text = commitment) => refusal(await accept(text, over));
    expect(await codes({ company: birch })).toEqual([409, 'other_company']);
    expect(await codes({ company: 'nonsense' })).toEqual([400, 'invalid_domain']);
    expect(await codes({ commitment: 7 })).toEqual([400, 'invalid_request']);
    expect(await codes({}, 'a.b.c')).toEqual([409, 'not_readable']);
    for (const bad of ['', ' Sam', 'S\u202Eam', 'x'.repeat(201), 7]) expect(await codes({ name: bad })).toEqual([400, 'invalid_request']);
    expect(await codes({ reference: 'x'.repeat(201) })).toEqual([400, 'invalid_request']);
    expect(await codes({}, await sign({ now: () => Date.now() - 8 * 86_400_000 }))).toEqual([409, 'over']);
    const host = `_emilia.${acme.domain}`;
    dns.set(host, [[`emilia-key=${(await newCompanyKey()).key}`]]);
    expect(await codes()).toEqual([409, 'not_signed']);
    dns.set(host, [[`emilia-key=${acme.key};max=100USD`]]);
    expect(await codes()).toEqual([409, 'not_allowed']);
    dns.delete(host);
    expect(await codes()).toEqual([409, 'no_key']);
    dns.set(host, 'ESERVFAIL');
    expect((await accept(await sign({ job: 'PO-9' }))).status).toBe(503); // Not known is not a no.
    expect(await rows()).toEqual([]);
  });
  it('does not take bank details or agreements', async () => {
    const before = everything.length;
    for (const action of ['supplier.bank_account.change', 'terms.agree']) expect(refusal(await accept(await sign({ action, total: undefined })))).toEqual([409, 'not_kept']);
    expect(await rows()).toEqual([]);
    expect(everything.slice(before).join()).not.toContain('oak chair');
  });
  it('gives a proof about bank details or an agreement without seeing them', async () => {
    const signed = await sign({ action: 'terms.agree', job: 'TERMS-1', total: undefined });
    const ask = (over = {}) => exchange('/signed/seen', { company: acme.domain, key: acme.key, fingerprint: 'sha256:' + crypto.createHash('sha256').update(signed).digest('hex'), ...over });
    const { status, body } = await ask();
    expect(status).toBe(200);
    expect(await fingerprint(new TextEncoder().encode(signed))).toBe(decodeJwt(body.record).commitment_hash);
    const { keys: [{ x: emiliaKey }] } = await (await web('GET', '/api/v1/standing/jwks')).json();
    dns.clear(); // The company replaces its key, and we are gone.
    const proof = proofFile(signed, body.record);
    const read = (file: string, over = {}) => readRecord(file, { from: acme.domain, emiliaKey, ...over });
    for (const file of [proof, proof.replaceAll('\n', '\r\n')]) expect(await read(file)).toMatchObject({ commitment: { action: 'terms.agree', job: 'TERMS-1' }, accepted: null, keySeenAt: expect.any(Number) });
    // It is about this one request, by this company, and about nothing else.
    expect(await read(proofFile(await sign({ action: 'terms.agree', job: 'TERMS-1', total: undefined }), body.record))).toBeNull();
    expect(await read(body.record)).toBeNull();
    expect(await read(proof, { from: birch })).toBeNull();
    expect(await read(proof, { emiliaKey: acme.key })).toBeNull();
    expect(await read(`${proof}\n${body.record}`)).toBeNull();
    // We say it only while the key is there.
    expect(refusal(await ask())).toEqual([409, 'not_signed']);
    expect(refusal(await ask({ company: 'x' }))).toEqual([400, 'invalid_domain']);
    for (const bad of [{ key: 7 }, { fingerprint: 'sha256:1' }, { fingerprint: ['sha256:' + '0'.repeat(64)] }, { fingerprint: 'sha256:' + '0'.repeat(64) + '\n' }]) expect(refusal(await ask(bad))).toEqual([400, 'invalid_request']);
    expect(await rows()).toEqual([]);
  });
  it('proves nothing about another company, and nothing that the domain does not allow', async () => {
    const { keys: [{ x: emiliaKey }] } = await (await web('GET', '/api/v1/standing/jwks')).json();
    const statement = async (signed: string, company: string, key: string) => (await exchange('/signed/seen', { company, key, fingerprint: await fingerprint(new TextEncoder().encode(signed)) })).body.record;
    // Somebody signs as acme, with a key that stands only in their own domain.
    const evil = { ...await newCompanyKey(), domain: name('evil') };
    publish(`_emilia.${evil.domain}`, `emilia-key=${evil.key}`);
    const forged = await sign({ key: evil.key, secret: evil.secret, action: 'supplier.bank_account.change', job: 'BANK-1', total: undefined });
    const about = await statement(forged, evil.domain, evil.key);
    for (const from of [acme.domain, evil.domain]) expect(await readRecord(proofFile(forged, about), { from, emiliaKey })).toBeNull();
    // Acme's own agent key signs what its line does not allow.
    dns.set(`_emilia.${acme.domain}`, [[`emilia-key=${acme.key};by=agents;max=1000USD`]]);
    const bank = await sign({ action: 'supplier.bank_account.change', job: 'BANK-2', total: undefined });
    expect(await readRecord(proofFile(bank, await statement(bank, acme.domain, acme.key)), { from: acme.domain, emiliaKey })).toBeNull();
    // Without that limit the same file is proof.
    dns.set(`_emilia.${acme.domain}`, [[`emilia-key=${acme.key};by=people`], ['v=spf1 -all']]);
    const good = await statement(bank, acme.domain, acme.key);
    expect(decodeJwt(good).key_lines).toEqual([`emilia-key=${acme.key};by=people`]);
    expect(await readRecord(proofFile(bank, good), { from: acme.domain, emiliaKey })).toMatchObject({ commitment: { job: 'BANK-2' } });
  });
  it('lets a company take back the numbers that somebody took with its stolen key', async () => {
    const northwind = await signUp('Northwind', acme.domain);
    const stranger = await signUp('Stranger', name('stranger'));
    const account = async (key: string) => (await web('GET', '/api/v1/exchange/account', undefined, key)).json();
    const free = async (key: string, job = 'PO-7') => refusal(await exchange('/jobs/release', { action: 'order.place', job }, key));
    const stolen = await sign({ to: birch, total: usd('1') });
    const taken = await accept(stolen, { name: 'Pat Lee' });
    const later = await sign({ to: birch, total: usd('1'), job: 'PO-7' }); // Signed before, and used after.
    expect((await account(northwind.key)).signed).toMatchObject([{ job: 'PO-7', receiver_domain: birch, accepted_by: 'Pat Lee', released_at: null }]);
    expect((await account(stranger.key)).signed).toEqual([]);
    const confirmation = taken.body.accepted.confirmation;
    expect(decodeJwt((await exchange('/record', { clearing_id: confirmation }, northwind.key)).body.record)).toMatchObject({ job: 'PO-7', typed_name: 'Pat Lee' });
    expect(refusal(await exchange('/record', { clearing_id: confirmation }, stranger.key))).toEqual([404, 'job_not_found']);
    expect(refusal(await exchange('/signed', { commitment: later, company: acme.domain }))).toEqual([409, 'number_taken']); // Said before anyone counts on it.

    expect(await free(northwind.key)).toEqual([409, 'key_still_shown']);
    expect(await free(stranger.key)).toEqual([404, 'job_not_found']);
    const replaced = await newCompanyKey();
    const host = `_emilia.${acme.domain}`;
    unpublish(host, `emilia-key=${acme.key}`); publish(host, `emilia-key=${replaced.key}`);
    // Whoever has the domain for a moment can open an account, and cannot use it for this.
    expect(await free(northwind.key)).toEqual([409, 'account_too_new']);
    await sql("UPDATE public.company_accounts SET verified_at = now() - interval '25 hours' WHERE organization_id = $1", [northwind.id]);
    expect((await exchange('/jobs/release', { action: 'order.place', job: 'po-7' }, northwind.key)).body).toEqual({ released: true });
    expect(await free(northwind.key)).toEqual([404, 'job_not_found']);
    expect((await account(northwind.key)).signed).toMatchObject([{ released_at: expect.any(String) }]);
    // It is no reason to pay anybody, and it is not hidden either. Whoever holds the old file hears of it.
    const looked = await exchange('/record', { order: 'PO-7' }, northwind.key);
    expect(refusal(looked)).toEqual([409, 'order_freed']);
    expect(looked.body.freed.map((r: string) => decodeJwt(r))).toMatchObject([{ to: birch, released_at: expect.any(Number) }]);
    expect(looked.body.records).toBeUndefined();
    expect((await accept(stolen)).body).toMatchObject({ before: true, accepted: { released_at: expect.any(String) } });
    // The old key is out. The number works with the new one, for something signed since then.
    expect(refusal(await accept(later))).toEqual([409, 'not_signed']);
    // Some of DNS still shows it, and this one is dated after the number was freed.
    publish(host, `emilia-key=${acme.key}`);
    for (const job of ['PO-7', 'PO-9']) expect(refusal(await accept(await sign({ job, to: birch, now: () => Date.now() + 200_000 }), { again: true }))).toEqual([409, 'number_taken']);
    unpublish(host, `emilia-key=${acme.key}`);
    const own = { key: replaced.key, secret: replaced.secret };
    expect(refusal(await accept(await sign({ ...own, now: () => Date.now() - 60_000 })))).toEqual([409, 'number_taken']);
    await new Promise((done) => { setTimeout(done, 1100); }); // Signing times are in whole seconds.
    expect((await accept(await sign(own))).status).toBe(200);
    const { body: both } = await exchange('/record', { order: 'PO-7' }, northwind.key);
    expect([both.records, both.freed].map((list) => list.map((r: string) => decodeJwt(r).to))).toEqual([[arden], [birch]]);
  }, 20_000);
  it('asks a supplier that accepted a number before it takes that number again', async () => {
    const northwind = await signUp('Northwind', acme.domain);
    const supplier = await signUp('Arden', arden);
    await sql("UPDATE public.company_accounts SET verified_at = now() - interval '25 hours' WHERE organization_id = $1", [northwind.id]);
    const dana = person(northwind, 'dana', 'Dana Reyes');
    const connected = await connect(northwind, 'okta', [dana]);
    await connected.finish();
    const authority = (await post('/people', { directory_id: connected.id, email: dana.login, action: 'order.place' }, northwind.key)).body.authority_id;
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const { body: { agent_id: agentId } } = await exchange('/agents', { person_authority_id: authority, agent: 'Buying agent', public_key: publicKey.export({ format: 'jwk' }), person: 'never' }, northwind.key);
    await exchange('/terms', { action: 'order.place', fields: FIELDS, person: 'never' }, supplier.key);
    const [one, two] = [await accept(await sign()), await accept(await sign({ job: 'PO-8' }))];
    // An ordinary change of keys, and then the company frees what was done.
    const replaced = await newCompanyKey();
    const host = `_emilia.${acme.domain}`;
    unpublish(host, `emilia-key=${acme.key}`); publish(host, `emilia-key=${replaced.key}`);
    for (const job of ['PO-7', 'PO-8']) expect((await exchange('/jobs/release', { action: 'order.place', job }, northwind.key)).status).toBe(200);
    await new Promise((done) => { setTimeout(done, 1100); });

    const own = { key: replaced.key, secret: replaced.secret };
    const again = await sign(own);
    const earlier = [{ confirmation: one.body.accepted.confirmation, accepted_at: expect.any(String), freed_at: expect.any(String) }];
    expect((await exchange('/signed', { commitment: again, company: acme.domain })).body).toEqual({ state: 'waiting', earlier });
    const asked = await accept(again);
    expect(refusal(asked)).toEqual([409, 'accepted_earlier']);
    expect(asked.body.earlier).toEqual(earlier);
    expect(refusal(await accept(again, { again: 'yes' }))).toEqual([409, 'accepted_earlier']);
    expect((await accept(again, { again: true })).body).toMatchObject({ state: 'accepted' });
    // Another company knows nothing of it, and learns nothing.
    expect((await exchange('/signed', { commitment: await sign({ ...own, job: 'PO-8', to: birch }), company: acme.domain })).body).toEqual({ state: 'waiting' });
    // The same when the order comes by the agent, to the supplier's own system.
    const instruction = await signInstruction({ key: privateKey.export({ format: 'jwk' }), agentId, from: acme.domain, to: arden, action: 'order.place', job: 'PO-8', details: DETAILS, fields: FIELDS, total: usd('10') });
    const cleared = await exchange('/clear', { instruction, from: acme.domain }, supplier.key);
    expect(refusal(cleared)).toEqual([409, 'accepted_earlier']);
    expect(cleared.body.earlier).toMatchObject([{ confirmation: two.body.accepted.confirmation }]);
    expect((await exchange('/clear', { instruction, from: acme.domain, again: true }, supplier.key)).status).toBe(200);
    // That instruction is no signed request. Whoever has it learns nothing here, least of all an address.
    const nosy = await exchange('/signed', { commitment: instruction, company: acme.domain });
    expect(refusal(nosy)).toEqual([409, 'not_readable']);
    expect(JSON.stringify(nosy.body)).not.toContain('dana');
  }, 20_000);
  it('gives no record that would prove nothing, and leaves out no line of the domain', async () => {
    const host = `_emilia.${acme.domain}`;
    const real = dns.get(host)!;
    // Dated just too far ahead. The company makes its own DNS slow, so that it is no longer too far when the answer comes.
    const ahead = await sign({ now: () => Date.now() + 301_500 });
    const get = dns.get;
    dns.get = ((h: string) => (h === host ? new Promise((done) => { setTimeout(() => done(real), 2500); }) : get.call(dns, h))) as any;
    try { expect(refusal(await accept(ahead))).toEqual([409, 'from_the_future']); } finally { dns.get = get; }
    // The limit is the 21st line.
    const others = await Promise.all(Array.from({ length: 19 }, async () => [`emilia-key=${(await newCompanyKey()).key}`]));
    dns.set(host, [...real, ...others, [`emilia-key=${acme.key};max=100USD`]]);
    expect((await accept(await sign())).status).toBe(503);
    dns.set(host, [...real, ...others]);
    expect((await accept(await sign())).status).toBe(200);
  }, 20_000);
  it('checks the time again in the database, and lets nobody make up a signer', async () => {
    const call = (over: Record<string, unknown> = {}) => {
      const args = { p_sender_domain: acme.domain, p_receiver_domain: arden, p_company_key: acme.key, p_key_lines: JSON.stringify([`emilia-key=${acme.key}`]), p_action_type: 'order.place', p_job: 'PO-9', p_fields: '{}', p_total: null, p_details: '{}', p_details_hash: 'h', p_commitment: 'c', p_commitment_hash: crypto.randomUUID(),
        p_signed_at: new Date().toISOString(), p_held_until: new Date(Date.now() + 60_000).toISOString(), p_person: 'Dana', p_agent: null, p_seen_at: new Date().toISOString(), p_name: 'Sam', p_reference: null, ...over };
      return sql(`SELECT public.accept_exchange_commitment(${Object.keys(args).map((k, i) => `${k} => $${i + 1}`).join(', ')}) AS r`, Object.values(args), 'service_role');
    };
    await expect(call({ p_held_until: new Date(Date.now() - 1).toISOString() })).rejects.toThrow('order_not_open');
    await expect(call({ p_company_key: null })).rejects.toThrow('invalid_request');
    for (const lines of [null, '[]']) await expect(call({ p_key_lines: lines })).rejects.toThrow('exchange_jobs_signer_known');
    await expect(call({ p_name: null })).rejects.toThrow('invalid_request');
    expect((await call())[0].r.clearing_id).toEqual(expect.any(String));
    expect((await call())[0].r).toEqual({ taken: true });
    await expect(sql('UPDATE public.exchange_jobs SET company_key = NULL WHERE sender_domain = $1', [acme.domain])).rejects.toThrow('exchange_jobs_signer_known');
    await expect(sql('UPDATE public.exchange_jobs SET company_key = NULL', [], 'service_role')).rejects.toThrow('permission denied');
    expect(await sql(`SELECT count(*)::int AS n FROM public.audit_events WHERE event_type = 'exchange.commitment.accepted' AND after_state->>'from' = $1`, [acme.domain])).toEqual([{ n: 1 }]);
  });
  it('is off without a signing key, and limits the tries for one request', async () => {
    delete process.env.EP_STANDING_SIGNING_KEY;
    const commitment = await sign();
    expect((await accept(commitment)).status).toBe(503);
    fresh();
    dns.set(`_emilia.${acme.domain}`, [['emilia-key=nothing']]);
    const old = RATE_LIMITS.exchange_order.max;
    try {
      RATE_LIMITS.exchange_order.max = 2;
      expect([(await accept(commitment)).status, (await accept(commitment)).status, (await accept(commitment)).status]).toEqual([409, 409, 429]);
    } finally { RATE_LIMITS.exchange_order.max = old; }
  });
  it('shows a company’s keys to anyone who asks', async () => {
    const says = async (company: string) => (await web('GET', `/api/v1/exchange/orders/rule?company=${company}`)).json();
    expect(await says(acme.domain)).toEqual({ company: acme.domain, confirmed_only: null, keys: [`emilia-key=${acme.key}`] });
    publish(`_emilia.${acme.domain}`, 'emilia-orders=all');
    expect(await says(acme.domain)).toMatchObject({ confirmed_only: 'all' });
    expect(await says(arden)).toEqual({ company: arden, confirmed_only: null, keys: [] });
  });
});
