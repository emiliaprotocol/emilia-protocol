// SPDX-License-Identifier: Apache-2.0
//
// Tests for lib/quorum-web.js — the in-browser (Web Crypto) EP-QUORUM-v1
// verifier used by /try/multi-party. Mints real ECDSA P-256 assertions with
// Web Crypto (available in the Node/vitest runtime) and asserts the same
// fail-closed behavior as packages/verify/quorum.js: a happy ordered quorum
// authorizes; each adversarial mutation drives the whole quorum invalid.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { parseInstant, verifyQuorum } from '../lib/quorum-web.js';
import { parseInstant as parseNodeInstant } from '../packages/verify/instant.js';
import { verifyQuorum as verifyNodeQuorum } from '../packages/verify/src/quorum.js';

const HOST = 'emiliaprotocol.ai';
const utf8 = (s) => new TextEncoder().encode(s);
const b64u = (b) => Buffer.from(b).toString('base64url');
const canon = (v) => v === null || typeof v !== 'object' ? JSON.stringify(v)
  : Array.isArray(v) ? `[${v.map(canon).join(',')}]`
    : `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',')}}`;
const sha = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
function rawToDer(raw) {
  const enc = (v) => { let i = 0; while (i < v.length - 1 && v[i] === 0) i++; let b = v.subarray(i); if (b[0] & 0x80) { const t = new Uint8Array(b.length + 1); t.set(b, 1); b = t; } return b; };
  const rb = enc(raw.subarray(0, 32)); const sb = enc(raw.subarray(32, 64));
  const L = 2 + rb.length + 2 + sb.length; const o = new Uint8Array(2 + L); let p = 0;
  o[p++] = 0x30; o[p++] = L; o[p++] = 0x02; o[p++] = rb.length; o.set(rb, p); p += rb.length;
  o[p++] = 0x02; o[p++] = sb.length; o.set(sb, p); return o;
}
async function signSim(context, { wrongKey = false, pair: suppliedPair = null } = {}) {
  const pair = suppliedPair || await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const verKey = wrongKey ? (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])).publicKey : pair.publicKey;
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', verKey));
  const ch = b64u(await sha(utf8(canon(context))));
  const cd = utf8(JSON.stringify({ type: 'webauthn.get', challenge: ch, origin: `https://${HOST}`, crossOrigin: false }));
  const ad = new Uint8Array(37); ad.set(await sha(utf8(HOST)), 0); ad[32] = 0x05;
  const signed = new Uint8Array(ad.length + 32); signed.set(ad, 0); signed.set(await sha(cd), ad.length);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, signed));
  return { approver_public_key: b64u(spki), signoff: { '@type': 'ep.signoff', context, webauthn: { authenticator_data: b64u(ad), client_data_json: b64u(cd), signature: b64u(rawToDer(sig)) } }, _pair: pair };
}

const ROSTER = [
  { role: 'program_officer', approver: 'ep:po' },
  { role: 'authorizing_official', approver: 'ep:ao' },
  { role: 'inspector_general', approver: 'ep:ig' },
];
let ACTION;
const INITIATOR = 'ent_agent_7'; // distinct from every roster approver (initiator-exclusion SoD)
const ctx = (slot, i, appr, ah) => ({ action_hash: ah ?? ACTION, policy: 'p', role: slot.role, approver: appr ?? slot.approver, initiator: INITIATOR, nonce: b64u(crypto.getRandomValues(new Uint8Array(16))), issued_at: new Date(Date.UTC(2026, 5, 11, 0, i) ).toISOString() });
const ordered = () => ({ mode: 'ordered', required: 3, approvers: ROSTER.map((r) => ({ role: r.role, approver: r.approver })), distinct_humans: true, window_sec: 900 });
const quorum = (members, policy) => ({ '@type': 'ep.quorum', action_hash: ACTION, policy: policy ?? ordered(), members });
const member = async (i, opts, appr, ah) => ({ ...await signSim(ctx(ROSTER[i], i, appr, ah), opts), role: ROSTER[i].role });

const SIGNOFF_CHAIN_PROFILE = 'EP-QUORUM-SIGNOFF-CHAIN-v1';
const signoffHash = async (signoff) => Array.from(
  await sha(utf8(`${SIGNOFF_CHAIN_PROFILE}\0${canon(signoff)}`)),
  (x) => x.toString(16).padStart(2, '0'),
).join('');
const strongPolicy = () => ({ ...ordered(), ordered_chain: true, ordered_chain_profile: SIGNOFF_CHAIN_PROFILE });

describe.each([
  ['browser', verifyQuorum],
  ['node', verifyNodeQuorum],
])('%s completed-signoff ordering regression', (_name, verify) => {
  it.each([false, true])('rejects reverse signing of precomputed context-only links (profile present: %s)', async (withProfile) => {
    ACTION = 'a'.repeat(64);
    const contexts = ROSTER.map((slot, i) => ctx(slot, i));
    for (let i = 1; i < contexts.length; i++) {
      contexts[i].prev_context_hash = Array.from(await sha(utf8(canon(contexts[i - 1]))),
        (x) => x.toString(16).padStart(2, '0')).join('');
    }
    const members = [];
    const actualSigningOrder = [];
    // These are real signatures made in the reverse of the claimed order.
    // Every context is available before any predecessor has signed.
    for (let i = contexts.length - 1; i >= 0; i--) {
      members[i] = { ...await signSim(contexts[i]), role: ROSTER[i].role };
      actualSigningOrder.push(ROSTER[i].approver);
    }
    expect(actualSigningOrder).toEqual(['ep:ig', 'ep:ao', 'ep:po']);
    const policy = withProfile ? strongPolicy() : { ...ordered(), ordered_chain: true };
    const result = await verify(quorum(members, policy), { rpId: HOST });
    expect(result.checks.all_signatures_valid).toBe(true);
    expect(result.valid).toBe(false);
    expect(result.checks.chain_linked).toBe(false);
  });

  it('accepts a chain whose next challenge binds the completed predecessor signoff', async () => {
    ACTION = 'a'.repeat(64);
    const members = [];
    for (let i = 0; i < ROSTER.length; i++) {
      const context = ctx(ROSTER[i], i);
      if (i > 0) context.prev_signoff_hash = await signoffHash(members[i - 1].signoff);
      members.push({ ...await signSim(context), role: ROSTER[i].role });
    }
    const result = await verify(quorum(members, strongPolicy()), { rpId: HOST });
    expect(result.valid).toBe(true);
    expect(result.checks.chain_linked).toBe(true);

    // A different valid signature of the same predecessor context is a
    // different completed artifact and must not satisfy the existing link.
    members[0] = { ...await signSim(members[0].signoff.context, { pair: members[0]._pair }), role: ROSTER[0].role };
    const substituted = await verify(quorum(members, strongPolicy()), { rpId: HOST });
    expect(substituted.checks.all_signatures_valid).toBe(true);
    expect(substituted.checks.chain_linked).toBe(false);
    expect(substituted.valid).toBe(false);
  });

  it('pins the complete relying-party policy and rejects stripped or mutated requirements', async () => {
    ACTION = 'a'.repeat(64);
    const policy = strongPolicy();
    const members = [];
    for (let i = 0; i < ROSTER.length; i++) {
      const context = ctx(ROSTER[i], i);
      if (i > 0) context.prev_signoff_hash = await signoffHash(members[i - 1].signoff);
      members.push({ ...await signSim(context), role: ROSTER[i].role });
    }
    expect((await verify(quorum(members, policy), { rpId: HOST, expectedPolicy: policy })).valid).toBe(true);
    const stripped = { ...policy };
    delete stripped.ordered_chain;
    delete stripped.ordered_chain_profile;
    for (const candidate of [stripped, { ...policy, required: 2 }, { ...policy, ordered_chain_profile: 'unknown' }]) {
      const result = await verify(quorum(members, candidate), { rpId: HOST, expectedPolicy: policy });
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('quorum_policy_mismatch');
    }
    expect((await verify(quorum(members, policy), { rpId: HOST, expectedPolicy: null })).valid).toBe(false);
  });

  it('accepts exactly the first k completed signoffs for ordered k-of-n', async () => {
    ACTION = 'a'.repeat(64);
    const first = { ...await signSim(ctx(ROSTER[0], 0)), role: ROSTER[0].role };
    const secondContext = { ...ctx(ROSTER[1], 1), prev_signoff_hash: await signoffHash(first.signoff) };
    const second = { ...await signSim(secondContext), role: ROSTER[1].role };
    const policy = { ...strongPolicy(), required: 2 };
    expect((await verify(quorum([first, second], policy), { rpId: HOST, expectedPolicy: policy })).valid).toBe(true);
  });
});

// The signed text decides whether a member approved. The browser twin and the
// package must give the same verdict, the same failing check and the same reason.
describe.each([
  ['browser', verifyQuorum],
  ['node', verifyNodeQuorum],
])('%s reads what every member signed', (_name, verify) => {
  const APPROVED = { decision: 'approved' };
  const policy = { mode: 'threshold', required: 2, approvers: ROSTER.map((r) => ({ role: r.role, approver: r.approver })), distinct_humans: true, window_sec: 900 };
  const judge = async (...extras) => {
    ACTION = 'a'.repeat(64);
    const members = await Promise.all(extras.map(async (extra, i) => (
      { ...await signSim({ ...ctx(ROSTER[i], i), ...extra }), role: ROSTER[i].role })));
    const { valid, checks, reason } = await verify(quorum(members, policy), { rpId: HOST });
    return [valid, Object.keys(checks).filter((name) => !checks[name]), reason];
  };

  it.each([
    ['say approved', APPROVED, APPROVED],
    ['predate typed decisions', {}, {}],
    ['name one ceremony and one audience', { ...APPROVED, authorization_instance: 'i1', audience: 'https://a.example' }, { ...APPROVED, authorization_instance: 'i1', audience: 'https://a.example' }],
  ])('accepts members that %s', async (_case, first, second) => {
    expect(await judge(first, second)).toEqual([true, [], undefined]);
  });

  it.each(['denied', 'rejected', 'APPROVED', '', null, true])('refuses a document with a third member that answered %j', async (decision) => {
    expect(await judge(APPROVED, APPROVED, { decision })).toEqual([false, ['decisions_approved'], 'quorum_decision_not_approved']);
  });

  it('counts no refusal toward the threshold', async () => {
    const [valid, failing, reason] = await judge({ decision: 'denied' }, { decision: 'denied' });
    expect([valid, reason]).toEqual([false, 'quorum_decision_not_approved']);
    expect(failing).toContain('threshold_met');
    expect(failing).not.toContain('all_signatures_valid');
  });

  it('puts a member whose issued_at cannot be read inside no window', async () => {
    expect(await judge({}, { issued_at: '2026-06-11T02:01:00.0000000001+02:00' })).toEqual([true, [], undefined]);
    for (const issued_at of ['2026-06-11', '2026-06-11T00:01:00', '2026-06-11 00:01:00Z', 1781136060000, null]) {
      expect(await judge({}, { issued_at })).toEqual([false, ['within_window'], undefined]);
    }
  });

  it.each([
    ['authorization_instance', 'authorization_instance_shared', 'quorum_authorization_instance_mismatch'],
    ['audience', 'audience_shared', 'quorum_audience_mismatch'],
  ])('refuses members that do not share one %s', async (field, check, reason) => {
    for (const [first, second] of [['one', 'two'], ['one', undefined], [undefined, 'one'], ['', ''], [null, null]]) {
      const extra = (value) => (value === undefined ? APPROVED : { ...APPROVED, [field]: value });
      expect(await judge(extra(first), extra(second))).toEqual([false, [check], reason]);
    }
  });
});

it('the browser twin gives the published answer to every quorum vector', async () => {
  const { vectors } = JSON.parse(readFileSync(new URL('../conformance/vectors/quorum.v1.json', import.meta.url), 'utf8'));
  for (const { id, quorum: document, expect: published } of vectors) {
    const { valid } = await verifyQuorum(document, { rpId: 'emiliaprotocol.ai', allowedOrigins: ['https://www.emiliaprotocol.ai'] });
    expect(valid, id).toBe(published.valid);
  }
});

describe('time text in the browser twin', () => {
  it('reads the shared table exactly as the published package does', () => {
    const table = JSON.parse(readFileSync(new URL('../conformance/vectors/time-text.v1.json', import.meta.url), 'utf8'));
    for (const { text, ms } of table.cases) {
      expect(parseInstant(text), JSON.stringify(text)).toBe(ms ?? NaN);
      expect(parseNodeInstant(text), JSON.stringify(text)).toBe(ms ?? NaN);
    }
    for (const value of [...table.not_text, undefined]) expect(parseInstant(value)).toBeNaN();
  });
});

describe('lib/quorum-web.js — EP-QUORUM-v1 (Web Crypto)', () => {
  it('authorizes a genuine ordered 3-of-3 quorum (every check passes)', async () => {
    ACTION = Array.from(await sha(utf8(canon({ a: 'release', amt: 40000000 }))), (x) => x.toString(16).padStart(2, '0')).join('');
    const m = [await member(0), await member(1), await member(2)];
    const r = await verifyQuorum(quorum(m), { rpId: HOST, allowedOrigins: [`https://${HOST}`] });
    expect(r.valid).toBe(true);
    for (const v of Object.values(r.checks)) expect(v).toBe(true);
  });

  it('authorizes a threshold 2-of-3 quorum', async () => {
    const pol = { mode: 'threshold', required: 2, approvers: ROSTER.map((r) => ({ role: r.role, approver: r.approver })), distinct_humans: true, window_sec: 900 };
    const m = [await member(0), await member(2)];
    expect((await verifyQuorum(quorum(m, pol), { rpId: HOST })).valid).toBe(true);
  });

  it('rejects: under threshold', async () => {
    const r = await verifyQuorum(quorum([await member(0), await member(1)]), { rpId: HOST });
    expect(r.valid).toBe(false); expect(r.checks.threshold_met).toBe(false);
  });

  it('rejects: a role and a name split at another blank', async () => {
    // Smith signs as "cfo John". The seat belongs to John Smith, the cfo.
    const pol = { mode: 'threshold', required: 2, approvers: [{ role: 'cfo', approver: 'John Smith' }, ROSTER[1]], distinct_humans: true, window_sec: 900 };
    const smith = { ...await member(0, {}, 'Smith'), role: 'cfo John' };
    const r = await verifyQuorum(quorum([smith, await member(1)], pol), { rpId: HOST });
    expect(r.valid).toBe(false); expect(r.checks.roles_admitted).toBe(false); expect(r.checks.threshold_met).toBe(false);
    const john = { ...await member(0, {}, 'John Smith'), role: 'cfo' };
    expect((await verifyQuorum(quorum([john, await member(1)], pol), { rpId: HOST })).valid).toBe(true);
  });

  it('rejects: same human in two slots (separation of duties)', async () => {
    const m = [await member(0), await member(1), await member(2, {}, 'ep:po')];
    const r = await verifyQuorum(quorum(m), { rpId: HOST });
    expect(r.valid).toBe(false); expect(r.checks.distinct_humans).toBe(false);
  });

  it('rejects: a member signed a different action', async () => {
    const m = [await member(0), await member(1), await member(2, {}, undefined, 'f'.repeat(64))];
    const r = await verifyQuorum(quorum(m), { rpId: HOST });
    expect(r.valid).toBe(false); expect(r.checks.action_binding).toBe(false);
  });

  it('rejects: one bad signature', async () => {
    const m = [await member(0), await member(1, { wrongKey: true }), await member(2)];
    const r = await verifyQuorum(quorum(m), { rpId: HOST });
    expect(r.valid).toBe(false); expect(r.checks.all_signatures_valid).toBe(false);
  });

  it('rejects: a non-canonical device-key encoding cannot fill a seat', async () => {
    const pol = { mode: 'threshold', required: 2, approvers: ROSTER.slice(0, 2), distinct_humans: true, window_sec: 900 };
    const firstSigned = await signSim(ctx(ROSTER[0], 0), {});
    const secondSigned = await signSim(ctx(ROSTER[1], 1), { pair: firstSigned._pair });
    const first = { ...firstSigned, role: ROSTER[0].role };
    const second = { ...secondSigned, role: ROSTER[1].role, approver_public_key: secondSigned.approver_public_key + '=' };
    const result = await verifyQuorum(quorum([first, second], pol), { rpId: HOST });
    expect(result.valid).toBe(false);
    expect(result.checks.all_signatures_valid).toBe(false);
  });

  it('rejects: an unknown policy mode is not treated as threshold', async () => {
    const pol = { mode: 'advisory', required: 2, approvers: ROSTER.slice(0, 2), distinct_humans: true, window_sec: 900 };
    const result = await verifyQuorum(quorum([await member(0), await member(1)], pol), { rpId: HOST });
    expect(result.valid).toBe(false);
  });

  it('rejects: ordered_chain true with a broken signed predecessor link', async () => {
    const first = { ...await signSim(ctx(ROSTER[0], 0), {}), role: ROSTER[0].role };
    const secondContext = { ...ctx(ROSTER[1], 1), prev_context_hash: '0'.repeat(64) };
    const second = { ...await signSim(secondContext, {}), role: ROSTER[1].role };
    const thirdContext = { ...ctx(ROSTER[2], 2), prev_context_hash: '1'.repeat(64) };
    const third = { ...await signSim(thirdContext, {}), role: ROSTER[2].role };
    const policy = { ...ordered(), ordered_chain: true };
    const result = await verifyQuorum(quorum([first, second, third], policy), { rpId: HOST });
    expect(result.valid).toBe(false);
    expect(result.checks.chain_linked).toBe(false);
  });

  it('rejects: an ineligible role/approver', async () => {
    const pol = { mode: 'threshold', required: 2, approvers: ROSTER.map((r) => ({ role: r.role, approver: r.approver })), distinct_humans: true, window_sec: 900 };
    const intruder = { ...await signSim(ctx({ role: 'intern' }, 1, 'ep:nobody')), role: 'intern' };
    const r = await verifyQuorum(quorum([await member(0), intruder], pol), { rpId: HOST });
    expect(r.valid).toBe(false); expect(r.checks.roles_admitted).toBe(false);
  });

  it('fails closed on malformed input without throwing', async () => {
    for (const bad of [null, {}, { policy: {}, members: [] }]) {
      expect((await verifyQuorum(bad, { rpId: HOST })).valid).toBe(false);
    }
  });
});
