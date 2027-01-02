// SPDX-License-Identifier: Apache-2.0
//
// What has to stand behind a new passkey of an approver (lib/approver-passkeys.ts).
// An API key speaks for the organization, and only a person's own passkey speaks for
// that person: so a key alone must not be able to make the person who approves what
// it asks for. Nobody is refused a new passkey. One that nobody confirmed counts
// after 72 hours, and until then its approver is shown it and can take it away.
//
// The real routes from enrollment to consumption, the real key check and the real
// signature check. Only the database is a stand-in. The database's own half of the
// rule is in ./approver-passkey-confirmation-postgres.integration.test.ts.

import crypto from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { registryWithGrant } from './helpers/authority-registry-rows.js';
import { createMemoryDatabase, decideWithPasskey, type MemoryDatabase } from './helpers/guard-approval-world.js';
import { createSoftAuthenticator, FLAG_UP } from './helpers/soft-webauthn-authenticator.js';

const world = vi.hoisted(() => ({ db: null as any }));
vi.mock('@/lib/write-guard', () => ({ getGuardedClient: () => world.db.client }));
vi.mock('@supabase/supabase-js', () => ({ createClient: () => world.db.client }));
vi.mock('@/lib/rate-limit', () => ({ checkRateLimit: async () => ({ allowed: true }), getClientIP: () => '203.0.113.7' }));
vi.mock('@/lib/logger.js', () => ({ logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() } }));

import { POST as registerOptions } from '../app/api/v1/approvers/webauthn/register-options/route.js';
import { POST as registerVerify } from '../app/api/v1/approvers/webauthn/register-verify/route.js';
import { POST as createReceipt } from '../app/api/v1/trust-receipts/route.js';
import { POST as consumeReceipt } from '../app/api/v1/trust-receipts/[receiptId]/consume/route.js';
import { POST as requestSignoff } from '../app/api/v1/signoffs/request/route.js';
import { POST as options } from '../app/api/v1/signoffs/[signoffId]/webauthn-options/route.js';
import { POST as decide } from '../app/api/v1/signoffs/[signoffId]/approve-webauthn/route.js';
import { POST as removePasskey } from '../app/api/v1/signoffs/[signoffId]/remove-passkey/route.js';
import { removalChallenge, UNCONFIRMED_WAIT_MS } from '../lib/approver-passkeys.js';
import { listMobilePairingIdentityCredentials } from '../lib/mobile/store.js';

const ORG = 'org_1';
const AGENT = 'agent_1';
const [CFO, CEO, NEW] = ['cfo@corp.example', 'ceo@corp.example', 'new@corp.example'];
const RP = { rpId: 'emiliaprotocol.ai', origin: 'https://www.emiliaprotocol.ai' };
type Authenticator = ReturnType<typeof createSoftAuthenticator>;

let db: MemoryDatabase;
const request = (path: string, key: string, body: unknown) => new Request(`${RP.origin}${path}`, {
  method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` }, body: JSON.stringify(body),
}) as any;
const answer = async (response: Response): Promise<any> => {
  const body = await response.json();
  return { ...body, status: response.status, code: String(body.type ?? '').split('/').at(-1) };
};
const authority = (approverId: string, over: object = {}) => db.insert('authorities', {
  authority_id: `authority:${approverId}`, organization_id: ORG, subject_type: 'human_approver', subject_ref: approverId, role: 'approver', assurance_class: 'A', status: 'active', action_scopes: null,
  valid_from: '2026-01-01T00:00:00.000Z', valid_to: null, revoked_at: null, ...over,
});

/** Opens an enrollment and makes a passkey for it. `send` stores it, with whatever else is sent. */
async function enrollment(approverId: string, { key = 'ep_live_enroller', passkey = createSoftAuthenticator() } = {}) {
  // The service looks for the newest challenge by its time, so two must not share a millisecond.
  await new Promise((resolve) => { setTimeout(resolve, 2); });
  const opened = await answer(await registerOptions(request('/api/v1/approvers/webauthn/register-options', key, { approver_id: approverId })));
  expect(opened.status, JSON.stringify(opened)).toBe(200);
  const attestation = passkey.register({ challenge: opened.options.challenge, ...RP });
  const send = async (more: object = {}) => answer(await registerVerify(request('/api/v1/approvers/webauthn/register-verify', key, { approver_id: approverId, attestation, ...more })));
  /** What the service says is missing, signed by this passkey. */
  const confirmedBy = async (by: Authenticator, change: object = {}) => by.assert({ challenge: (await send()).confirm.challenge, ...RP, ...change });
  return { opened, passkey, attestation, send, confirmedBy };
}
type Enrollment = Awaited<ReturnType<typeof enrollment>>;
/** The first passkey of the organization. */
async function first(approverId = CFO) {
  const mine = await enrollment(approverId);
  expect(await mine.send()).toMatchObject({ status: 201, vouched_by: 'enrollment_key', counts_from: null });
  return mine;
}
const credential = (tried: Enrollment) => db.table('approver_credentials').find((row) => row.credential_id === tried.passkey.credentialId);
async function refused(tried: Enrollment, more: object, code = 'passkey_cannot_confirm') {
  expect(await tried.send(more)).toMatchObject({ status: 409, code });
  expect(credential(tried)).toBeUndefined();
}

/** The agent asks this approver for a change of bank account, and somebody answers with this passkey. */
async function approved(approverId: string, passkey: Authenticator, sign: typeof decide = decide) {
  const receipt = await answer(await createReceipt(request('/api/v1/trust-receipts', 'ep_live_agent', { action_type: 'vendor_bank_account_change', target_resource_id: 'vendor:1' })));
  expect(receipt.status, JSON.stringify(receipt)).toBe(201);
  const { signoff_id: id } = await answer(await requestSignoff(request('/api/v1/signoffs/request', 'ep_live_agent', { receipt_id: receipt.receipt_id, approver_id: approverId })));
  const said = await decideWithPasskey(db, { options, decide: sign }, { approverId, passkey }, id);
  const consumed = await answer(await consumeReceipt(request('/consume', 'ep_live_agent', { action_hash: receipt.action_hash, executing_system: 'bank' }), { params: Promise.resolve({ receiptId: receipt.receipt_id }) }));
  return { said: said.status, why: String(said.body.type ?? '').split('/').at(-1), consumed: consumed.status };
}

beforeEach(() => {
  vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', undefined);
  vi.stubEnv('NEXT_PUBLIC_SUPABASE_URL', 'https://db.example.test');
  vi.stubEnv('SUPABASE_SERVICE_ROLE_KEY', 'service-role-key-for-tests');
  db = createMemoryDatabase();
  world.db = db;
  const keys: [string, string[]][] = [
    ['ep_live_agent', ['read', 'write']],
    ['ep_live_enroller', ['approver.enroll']],
    // One key for everything, as somebody might ask for to keep it simple.
    ['ep_live_both', ['read', 'write', 'approver.enroll']],
    ['ep_live_admin', ['admin']],
  ];
  for (const [key, permissions] of keys) {
    db.insert('entities', { id: `id:${key}`, status: 'active', entity_id: AGENT, organization_id: ORG }); // All of them the same entity.
    db.insert('api_keys', { key_hash: crypto.createHash('sha256').update(key).digest('hex'), entity_id: `id:${key}`, permissions, revoked_at: null });
  }
  for (const [table, rows] of Object.entries(registryWithGrant(ORG, AGENT))) db.table(table).push(...rows);
  for (const who of [CFO, CEO, NEW]) authority(who);
});
afterEach(() => vi.unstubAllEnvs());

/** The agent asks this approver for a change of bank account. Nobody has answered yet. */
async function asked(approverId: string) {
  const receipt = await answer(await createReceipt(request('/api/v1/trust-receipts', 'ep_live_agent', { action_type: 'vendor_bank_account_change', target_resource_id: 'vendor:1' })));
  const { signoff_id: id } = await answer(await requestSignoff(request('/api/v1/signoffs/request', 'ep_live_agent', { receipt_id: receipt.receipt_id, approver_id: approverId })));
  const at = { params: Promise.resolve({ signoffId: id as string }) };
  /** What the signing page is told when the approver starts to answer. */
  const page = async () => answer(await options(request('/options', '', { approver_id: approverId, decision: 'rejected' }), at));
  /** Somebody takes a waiting passkey of this approver away, with this passkey. */
  const remove = async (target: Enrollment | string, by: Authenticator, change: { challenge?: string; approver_id?: string; [k: string]: any } = {}) => {
    const credentialId = typeof target === 'string' ? target : target.passkey.credentialId;
    const { challenge = removalChallenge(ORG, credentialId), approver_id: named = approverId, ...rest } = change;
    return answer(await removePasskey(request('/remove', '', { approver_id: named, credential_id: credentialId, assertion: by.assert({ challenge, ...RP, ...rest }) }), at));
  };
  return { id, page, remove };
}
/** Enrolled without a confirmation, so it waits. */
async function waiting(approverId: string) {
  const mine = await enrollment(approverId);
  expect(await mine.send({ wait: true })).toMatchObject({ status: 201, vouched_by: 'enrollment_key', counts_from: expect.any(String) });
  return mine;
}
const hoursLater = (tried: Enrollment) => { credential(tried)!.valid_from = new Date(Date.now() - 1).toISOString(); };

describe('an approver who has a passkey, or had one', () => {
  it('confirms the next one with it', async () => {
    const own = await first();
    const other = await enrollment(CFO);
    expect(other.opened.confirm).toEqual({ by: 'own_passkey', nobody: false, or_counts_from: expect.any(String) });
    const answered = await other.send();
    expect(answered).toMatchObject({ status: 409, code: 'passkey_needs_confirmation' });
    expect(answered.confirm).toEqual({ by: 'own_passkey', nobody: false, or_counts_from: expect.any(String), challenge: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/), rpId: RP.rpId, credential_ids: [own.passkey.credentialId] });
    expect(credential(other)).toBeUndefined();

    expect(await other.send({ confirmation: await other.confirmedBy(own.passkey) })).toMatchObject({ status: 201, vouched_by: 'own_passkey', counts_from: null });
    // Two devices, both good. Either confirms a third.
    for (const { passkey } of [own, other]) expect(await approved(CFO, passkey)).toMatchObject({ said: 200, consumed: 200 });
    const third = await enrollment(CFO);
    expect(await third.send({ confirmation: await third.confirmedBy(other.passkey) })).toMatchObject({ status: 201 });
  });

  it('is never locked out: without it the new one is enrolled, and counts after 72 hours', async () => {
    const own = await first();
    const at = Date.now();
    const other = await enrollment(CFO);
    const said = await other.send({ wait: true });
    expect(said).toMatchObject({ status: 201, vouched_by: 'enrollment_key', counts_from: expect.any(String) });
    expect(UNCONFIRMED_WAIT_MS).toBe(72 * 60 * 60 * 1000);
    expect(Math.abs(Date.parse(said.counts_from) - at - UNCONFIRMED_WAIT_MS)).toBeLessThan(5_000);
    expect(credential(other)).toMatchObject({ key_class: 'A', valid_from: said.counts_from });
    // Until then it approves nothing, and the one they have goes on working.
    expect(await approved(CFO, other.passkey)).toMatchObject({ said: 403, why: 'credential_not_enrolled', consumed: 403 });
    expect(await approved(CFO, own.passkey)).toMatchObject({ said: 200, consumed: 200 });
    hoursLater(other);
    expect(await approved(CFO, other.passkey)).toMatchObject({ said: 200, consumed: 200 });
  });

  it('still has it on a device that makes the next one as well', async () => {
    // A device lets a new passkey take the place of one with the same user handle.
    const [own, next] = [await first(), await enrollment(CFO)];
    const handle = (tried: Enrollment) => Buffer.from(tried.opened.options.user.id, 'base64url');
    expect(handle(next)).not.toEqual(handle(own));
    // Nor may a handle say who somebody is, or be longer than 64 bytes. An approver's id can be.
    const long = await enrollment(`${'a'.repeat(110)}@corp.example`);
    for (const tried of [own, next, long]) expect(handle(tried).length).toBeLessThanOrEqual(64);
    expect(handle(own).toString('utf8')).not.toContain('cfo');
  });

  it('is asked for itself, for this passkey, and with a finger or a code', async () => {
    const own = await first();
    const colleague = await enrollment(CEO);
    await colleague.send({ confirmation: await colleague.confirmedBy(own.passkey) });
    const other = await enrollment(CFO);
    for (const confirmation of [
      await other.confirmedBy(other.passkey), // the new one itself
      await other.confirmedBy(createSoftAuthenticator()), // one nobody knows
      await other.confirmedBy(colleague.passkey), // another approver does not decide about somebody who has one
      { ...await other.confirmedBy(createSoftAuthenticator()), id: own.passkey.credentialId, rawId: own.passkey.credentialId }, // the id of one over the signature of another
      await other.confirmedBy(own.passkey, { challenge: other.opened.options.challenge }), // a yes to something else
      await other.confirmedBy(own.passkey, { origin: 'https://evil.example' }),
      await other.confirmedBy(own.passkey, { rpId: 'evil.example' }),
      await other.confirmedBy(own.passkey, { flags: FLAG_UP }), // nobody was asked for a finger or a code
      await other.confirmedBy(own.passkey, { clientData: { crossOrigin: true } }),
      {}, { id: own.passkey.credentialId }, { id: 7 }, 'yes', true,
    ]) await refused(other, { confirmation });
    // A confirmation that is no good is not quietly taken for "wait".
    await refused(other, { confirmation: await other.confirmedBy(colleague.passkey), wait: true });
    // This yes is no use with another passkey, not even one that takes the same id, nor for another enrollment.
    const yes = await other.confirmedBy(own.passkey);
    for (const credentialId of [undefined, other.passkey.credentialId]) {
      const attestation = createSoftAuthenticator({ credentialId }).register({ challenge: other.opened.options.challenge, ...RP });
      expect(await other.send({ confirmation: yes, attestation })).toMatchObject({ status: 409, code: 'passkey_cannot_confirm' });
    }
    const later = await enrollment(CFO, { passkey: other.passkey });
    await refused(later, { confirmation: yes });
    expect(await later.send({ confirmation: await later.confirmedBy(own.passkey) })).toMatchObject({ status: 201 });
  });

  it('is no better off after losing it: taking a passkey away does not start all over', async () => {
    const own = await first();
    const colleague = await enrollment(CEO);
    await colleague.send({ confirmation: await colleague.confirmedBy(own.passkey) });
    credential(own)!.revoked_at = new Date().toISOString();
    const again = await enrollment(CFO);
    expect(again.opened.confirm).toEqual({ by: 'own_passkey', nobody: true, or_counts_from: expect.any(String) });
    const answered = await again.send();
    expect(answered).toMatchObject({ status: 409, code: 'passkey_needs_confirmation', confirm: { nobody: true, credential_ids: [] } });
    expect(answered.detail).toContain('No passkey can confirm this one');
    // Neither the one that was taken away nor another approver stands in for the one they had.
    for (const { passkey } of [own, colleague]) await refused(again, { confirmation: await again.confirmedBy(passkey) });
    expect(await again.send({ wait: true })).toMatchObject({ status: 201, counts_from: expect.any(String) });
    expect(await approved(CFO, again.passkey)).toMatchObject({ why: 'passkey_counts_later', consumed: 403 });
  });
});

describe('an approver who never had one', () => {
  it('needs only the enrollment key while the organization has none at all, and that is written down', async () => {
    const own = await enrollment(CFO);
    expect(own.opened.confirm).toBeNull();
    expect(await own.send()).toMatchObject({ status: 201, vouched_by: 'enrollment_key', counts_from: null });
    expect(await approved(CFO, own.passkey)).toMatchObject({ said: 200, consumed: 200 });
    expect(db.events('approver.passkey.vouched')).toMatchObject([{
      actor_id: AGENT, target_type: 'approver_credential', target_id: own.passkey.credentialId,
      after_state: { organization_id: ORG, approver_id: CFO, challenge_id: expect.any(String), by: 'enrollment_key', counts_from: null },
    }]);
  });

  it('is confirmed by another approver, and counts at once', async () => {
    const own = await first();
    const theirs = await enrollment(NEW);
    expect(theirs.opened.confirm).toEqual({ by: 'colleague', nobody: false, or_counts_from: expect.any(String) });
    expect((await theirs.send()).confirm).toMatchObject({ by: 'colleague', nobody: false, credential_ids: [own.passkey.credentialId] });
    await refused(theirs, { confirmation: await theirs.confirmedBy(theirs.passkey) });
    const confirmation = await theirs.confirmedBy(own.passkey);
    expect(await theirs.send({ confirmation })).toMatchObject({ status: 201, vouched_by: 'colleague', counts_from: null });
    expect(await approved(NEW, theirs.passkey)).toMatchObject({ said: 200, consumed: 200 });
    expect(db.events('approver.passkey.vouched').at(-1)!.after_state).toMatchObject({ by: 'colleague', confirmed_by: CFO, confirming_credential_id: own.passkey.credentialId, assertion: confirmation });
  });

  it('is confirmed by an approver whatever their grant is for, and up to whatever amount: nothing is approved here', async () => {
    const own = await first();
    Object.assign(db.table('authorities').find((entry) => entry.subject_ref === CFO)!, { max_amount_usd: 100, currency: 'USD', action_scopes: ['large_payment_release'] });
    const theirs = await enrollment(NEW);
    expect(await theirs.send({ confirmation: await theirs.confirmedBy(own.passkey) })).toMatchObject({ status: 201, vouched_by: 'colleague', counts_from: null });
  });

  it('or waits 72 hours, counts for nothing until then, and from then on is somebody who has one', async () => {
    const own = await first();
    const theirs = await waiting(NEW);
    expect(await approved(NEW, theirs.passkey)).toMatchObject({ said: 409, why: 'passkey_counts_later', consumed: 403 });
    // It confirms nobody.
    const next = await enrollment(CEO);
    await refused(next, { confirmation: await next.confirmedBy(theirs.passkey) });
    // Nor can another approver now put a second one beside it that counts at once.
    const again = await enrollment(NEW);
    expect(again.opened.confirm).toEqual({ by: 'own_passkey', nobody: true, or_counts_from: expect.any(String) });
    await refused(again, { confirmation: await again.confirmedBy(own.passkey) });
    hoursLater(theirs);
    expect(await approved(NEW, theirs.passkey)).toMatchObject({ said: 200, consumed: 200 });
    expect(await again.send({ confirmation: await again.confirmedBy(theirs.passkey) })).toMatchObject({ status: 201, vouched_by: 'own_passkey' });
  });

  it('is not confirmed by somebody whose passkey ended, who may approve nothing, or who is elsewhere', async () => {
    const own = await first();
    const theirs = await enrollment(NEW);
    const confirmation = await theirs.confirmedBy(own.passkey);
    const row = credential(own)!;
    const grant = db.table('authorities').find((entry) => entry.subject_ref === CFO)!;
    const without = async (target: any, change: object, code?: string) => {
      const before = { ...target };
      Object.assign(target, change);
      await refused(theirs, { confirmation }, code);
      Object.assign(target, before);
    };
    await without(row, { revoked_at: new Date().toISOString() });
    await without(row, { valid_to: new Date(Date.now() - 1).toISOString() });
    await without(row, { valid_from: new Date(Date.now() + 60_000).toISOString() });
    await without(row, { key_class: 'C' });
    await without(grant, { revoked_at: new Date().toISOString(), status: 'revoked' });
    await without(grant, { valid_to: new Date(Date.now() - 1).toISOString() });
    await without(grant, { assurance_class: 'C' });
    await without(grant, { organization_id: 'org_2' });
    const elsewhere = createSoftAuthenticator();
    db.insert('approver_credentials', { ...row, id: undefined, organization_id: 'org_2', approver_id: 'cfo@other.example', credential_id: elsewhere.credentialId, public_key_cose: elsewhere.cosePublicKeyB64u });
    authority('cfo@other.example', { organization_id: 'org_2' });
    await refused(theirs, { confirmation: await theirs.confirmedBy(elsewhere) });
    db.outages.add('authorities');
    expect(await theirs.send({ confirmation })).toMatchObject({ status: 503, code: 'approver_directory_unavailable' });
    db.outages.clear();
    expect(await theirs.send({ confirmation })).toMatchObject({ status: 201 });
  });

  it('can be confirmed by any of many approvers', async () => {
    const own = await first();
    for (let i = 0; i < 60; i += 1) {
      const { credentialId, cosePublicKeyB64u } = createSoftAuthenticator();
      db.insert('approver_credentials', { organization_id: ORG, approver_id: `a${i}`, credential_id: credentialId, public_key_cose: cosePublicKeyB64u, key_class: 'A', sign_count: 0, transports: null, valid_from: null, valid_to: null, revoked_at: null });
    }
    const theirs = await enrollment(NEW);
    expect((await theirs.send()).confirm).toMatchObject({ nobody: false, credential_ids: [] }); // Too many to list: the browser offers what it finds.
    await refused(theirs, { confirmation: await theirs.confirmedBy(createSoftAuthenticator()) });
    credential(own)!.valid_to = new Date(Date.now() - 1).toISOString();
    await refused(theirs, { confirmation: await theirs.confirmedBy(own.passkey) });
    credential(own)!.valid_to = null;
    expect(await theirs.send({ confirmation: await theirs.confirmedBy(own.passkey) })).toMatchObject({ status: 201 });
  });

  it('is confirmed by a colleague only: not by a passkey of their own that came a moment ago', async () => {
    await first();
    for (let i = 0; i < 60; i += 1) {
      const { credentialId, cosePublicKeyB64u } = createSoftAuthenticator();
      db.insert('approver_credentials', { organization_id: ORG, approver_id: `a${i}`, credential_id: credentialId, public_key_cose: cosePublicKeyB64u, key_class: 'A', sign_count: 0, transports: null, valid_from: null, valid_to: null, revoked_at: null });
    }
    const theirs = await enrollment(NEW);
    // Two enrollments of one approver at the same moment: the other one is stored while this one is being checked.
    const other = createSoftAuthenticator();
    const confirmation = await theirs.confirmedBy(other);
    const { from } = db.client;
    let stored = false;
    db.client.from = ((name: string) => {
      const query: any = from(name);
      if (name !== 'approver_credentials') return query;
      const { eq } = query;
      query.eq = (column: string, value: unknown) => {
        if (column === 'credential_id' && value === other.credentialId && !stored) {
          stored = true;
          db.insert('approver_credentials', { organization_id: ORG, approver_id: NEW, credential_id: other.credentialId, public_key_cose: other.cosePublicKeyB64u, key_class: 'A', sign_count: 0, transports: null, valid_from: null, valid_to: null, revoked_at: null });
        }
        return eq(column, value);
      };
      return query;
    }) as typeof from;
    try { await refused(theirs, { confirmation }); } finally { db.client.from = from; }
    expect(stored).toBe(true);
    expect(db.events('approver.passkey.vouched').filter((event) => event.target_id === theirs.passkey.credentialId)).toEqual([]);
    // Asked again, it is what it is: one of their own, which confirms the next one.
    expect(await theirs.send({ confirmation })).toMatchObject({ status: 201, vouched_by: 'own_passkey', counts_from: null });
  });
});

describe('a passkey that nobody confirmed', () => {
  it('is shown to its approver wherever they sign, with the day from which it counts', async () => {
    const own = await first();
    const rogue = await waiting(CFO);
    const shown = await (await asked(CFO)).page();
    expect(shown).toMatchObject({ status: 200, options: { allowCredentials: [{ id: own.passkey.credentialId }] } });
    expect(shown.waiting).toEqual([{ credential_id: rogue.passkey.credentialId, enrolled_at: expect.any(String), counts_from: credential(rogue)!.valid_from, attested_by: AGENT }]);
    // Somebody whose only passkey waits is told so, and not that they have none.
    const theirs = await waiting(NEW);
    const told = await (await asked(NEW)).page();
    expect(told).toMatchObject({ status: 409, code: 'passkey_counts_later', counts_from: credential(theirs)!.valid_from, waiting: [{ credential_id: theirs.passkey.credentialId }] });
    expect(told.detail).toContain(credential(theirs)!.valid_from);
    // Once it counts, or once it is gone, there is nothing to show.
    hoursLater(rogue);
    credential(theirs)!.revoked_at = new Date().toISOString();
    expect((await (await asked(CFO)).page()).waiting).toEqual([]);
    expect(await (await asked(NEW)).page()).toMatchObject({ status: 404, code: 'approver_not_enrolled' });
  });

  it('is taken away by its approver with the passkey they have, and then never counts', async () => {
    const own = await first();
    const rogue = await waiting(CFO);
    const link = await asked(CFO);
    expect(await link.remove(rogue, own.passkey)).toEqual({ status: 200, code: '', removed: true, credential_id: rogue.passkey.credentialId, approver_id: CFO, removed_by: CFO });
    expect(credential(rogue)!.revoked_at).toEqual(expect.any(String));
    expect(db.events('approver.passkey.removed')).toMatchObject([{ actor_id: CFO, target_type: 'approver_credential', target_id: rogue.passkey.credentialId,
      after_state: { organization_id: ORG, approver_id: CFO, removed_by: CFO, removing_credential_id: own.passkey.credentialId, assertion: { id: own.passkey.credentialId } } }]);
    hoursLater(rogue);
    expect(await approved(CFO, rogue.passkey)).toMatchObject({ said: 403, consumed: 403 });
    expect((await link.page()).waiting).toEqual([]);
    // Once more changes nothing.
    expect(await link.remove(rogue, own.passkey)).toMatchObject({ status: 409, code: 'passkey_not_waiting' });
    expect(await approved(CFO, own.passkey)).toMatchObject({ said: 200, consumed: 200 });
  });

  it('is taken away by any approver whose passkey works, and by nobody else', async () => {
    const own = await first();
    const colleague = await enrollment(CEO);
    await colleague.send({ confirmation: await colleague.confirmedBy(own.passkey) });
    const [rogue, other, theirs] = [await waiting(CFO), await waiting(CFO), await waiting(NEW)];
    const link = await asked(CFO);
    const no = async (said: Promise<any>, status = 403, code = 'passkey_cannot_remove') => {
      expect(await said).toMatchObject({ status, code });
      expect(credential(rogue)!.revoked_at).toBeNull();
    };
    await no(link.remove(rogue, rogue.passkey)); // the waiting one itself
    await no(link.remove(rogue, other.passkey)); // another one that waits
    await no(link.remove(rogue, createSoftAuthenticator())); // one nobody knows
    await no(link.remove(rogue, own.passkey, { challenge: removalChallenge(ORG, other.passkey.credentialId) })); // a yes to taking another one away
    await no(link.remove(rogue, own.passkey, { challenge: removalChallenge('org_2', rogue.passkey.credentialId) }));
    await no(link.remove(rogue, own.passkey, { flags: FLAG_UP })); // nobody was asked for a finger or a code
    await no(link.remove(rogue, own.passkey, { origin: 'https://evil.example' }));
    const elsewhere = createSoftAuthenticator();
    db.insert('approver_credentials', { ...credential(own)!, id: undefined, organization_id: 'org_2', credential_id: elsewhere.credentialId, public_key_cose: elsewhere.cosePublicKeyB64u });
    await no(link.remove(rogue, elsewhere));
    const ended = { ...credential(colleague)! };
    for (const change of [{ revoked_at: new Date().toISOString() }, { valid_to: new Date(Date.now() - 1).toISOString() }, { key_class: 'C' }]) {
      Object.assign(credential(colleague)!, change);
      await no(link.remove(rogue, colleague.passkey));
      Object.assign(credential(colleague)!, ended);
    }
    // Only what waits, and only what belongs to the approver of this link.
    await no(link.remove(own, colleague.passkey), 409, 'passkey_not_waiting');
    await no(link.remove(theirs, own.passkey), 409, 'passkey_not_waiting');
    expect(credential(theirs)!.revoked_at).toBeNull();
    await no(link.remove('unknown', own.passkey), 409, 'passkey_not_waiting');
    await no(link.remove(rogue, own.passkey, { approver_id: NEW }), 403, 'approver_mismatch');
    expect(db.events('approver.passkey.removed')).toEqual([]);
    // Another approver notices it first.
    expect(await link.remove(rogue, colleague.passkey)).toMatchObject({ status: 200, removed: true, removed_by: CEO });
    expect(credential(other)!.revoked_at).toBeNull();
  });

  it('stays when its removal cannot be written down, or when the passkeys cannot be read', async () => {
    const own = await first();
    const rogue = await waiting(CFO);
    const link = await asked(CFO);
    const from = db.client.from;
    db.client.from = (name: string) => (name === 'audit_events' ? { ...from(name), insert: async () => ({ error: { message: 'audit is unavailable' } }) } : from(name));
    expect(await link.remove(rogue, own.passkey)).toMatchObject({ status: 500 });
    db.client.from = from;
    db.outages.add('approver_credentials');
    expect(await link.remove(rogue, own.passkey)).toMatchObject({ status: 503 });
    db.outages.clear();
    expect(credential(rogue)!.revoked_at).toBeNull();
    expect(await link.remove(rogue, own.passkey)).toMatchObject({ status: 200 });
  });
});

describe('when something fails on the way', () => {
  it('says from when a passkey counts when the database decided that it waits', async () => {
    const own = await enrollment(CFO);
    const { rpc } = db.client;
    const later = new Date(Date.now() + UNCONFIRMED_WAIT_MS).toISOString();
    db.client.rpc = async (name: string, args: any) => {
      const said: any = await rpc(name, args);
      return name === 'complete_webauthn_registration_atomic' ? { ...said, data: { ...said.data, valid_from: later } } : said;
    };
    expect(await own.send()).toMatchObject({ status: 201, vouched_by: 'enrollment_key', counts_from: later });
  });

  it('stores no passkey without the note, and none when the enrolled ones cannot be read', async () => {
    const own = await enrollment(CFO);
    db.outages.add('approver_credentials');
    expect(await own.send()).toMatchObject({ status: 503, code: 'approver_directory_unavailable' });
    db.outages.clear();
    const from = db.client.from;
    db.client.from = (name: string) => (name === 'audit_events' ? { insert: async () => ({ error: { message: 'audit is unavailable' } }) } : from(name));
    expect(await own.send()).toMatchObject({ status: 500, code: 'internal_error' });
    db.client.from = from;
    expect(credential(own)).toBeUndefined();
    expect(await own.send()).toMatchObject({ status: 201 });
  });

  it('leaves a waiting passkey good for nothing when its start cannot be stored', async () => {
    await first();
    const theirs = await enrollment(NEW);
    const from = db.client.from;
    db.client.from = (name: string) => {
      const query = from(name);
      if (name === 'approver_credentials') query.update = () => from('nothing_here');
      return query;
    };
    expect(await theirs.send({ wait: true })).toMatchObject({ status: 500 });
    db.client.from = from;
    expect(credential(theirs)!.key_class).toBe('C');
    // Not offered for signing.
    expect(await approved(NEW, theirs.passkey)).toEqual({ said: 404, why: 'approver_not_enrolled', consumed: 403 });
    // And its signature is worth nothing where one had been asked for already.
    const own = await waiting(CEO);
    hoursLater(own);
    const late: typeof decide = (...call) => { credential(own)!.key_class = 'C'; return decide(...call); };
    expect(await approved(CEO, own.passkey, late)).toEqual({ said: 403, why: 'credential_not_enrolled', consumed: 403 });
  });
});

describe('an organization that connects its directory', () => {
  const COO = 'coo@corp.example';
  /** The first provisioning token ends every passkey from before it. One had been taken away a minute earlier. */
  async function connected() {
    const [own, stolen] = [await first(), await enrollment(CEO)];
    await stolen.send({ confirmation: await stolen.confirmedBy(own.passkey) });
    credential(stolen)!.revoked_at = new Date(Date.now() - 60_000).toISOString();
    db.insert('scim_provisioning_tokens', { tenant_id: 'tenant_1', organization_id: ORG });
    credential(own)!.revoked_at = new Date().toISOString();
    for (const user_name of [CFO, CEO, NEW, COO]) db.insert('scim_users', { id: `user:${user_name}`, tenant_id: 'tenant_1', user_name, active: true });
    authority(COO);
    return { own, stolen };
  }

  it('leaves nobody waiting: a passkey from before it confirms the first one after it', async () => {
    const { own, stolen } = await connected();
    const theirs = await enrollment(NEW);
    expect(theirs.opened.confirm).toEqual({ by: 'colleague', before_directory: true, nobody: false, or_counts_from: expect.any(String) });
    expect((await theirs.send()).confirm).toMatchObject({ before_directory: true, credential_ids: [own.passkey.credentialId] });
    await refused(theirs, { confirmation: await theirs.confirmedBy(stolen.passkey) }); // That one was taken away before, for another reason.
    expect((await approved(CFO, own.passkey)).consumed).toBe(403); // It confirms, and approves nothing.
    expect(await theirs.send({ confirmation: await theirs.confirmedBy(own.passkey) })).toMatchObject({ status: 201, vouched_by: 'before_directory', enrollment_basis: 'directory', counts_from: null });
    // Somebody has one that works now. From here on the usual rule holds for those who never had one:
    const next = await enrollment(COO);
    expect(next.opened.confirm).toEqual({ by: 'colleague', nobody: false, or_counts_from: expect.any(String) });
    await refused(next, { confirmation: await next.confirmedBy(own.passkey) });
    expect(await next.send({ confirmation: await next.confirmedBy(theirs.passkey) })).toMatchObject({ status: 201, vouched_by: 'colleague' });
  });

  it('lets everybody confirm their own next one with the one they had, whoever came first', async () => {
    const { own, stolen } = await connected();
    const theirs = await enrollment(NEW);
    await theirs.send({ confirmation: await theirs.confirmedBy(own.passkey) });
    const mine = await enrollment(CFO);
    expect(mine.opened.confirm).toEqual({ by: 'own_passkey', before_directory: true, nobody: false, or_counts_from: expect.any(String) });
    expect((await mine.send()).confirm.credential_ids).toEqual([own.passkey.credentialId]);
    await refused(mine, { confirmation: await mine.confirmedBy(theirs.passkey) }); // Another approver does not stand in for the one they had.
    expect(await mine.send({ confirmation: await mine.confirmedBy(own.passkey) })).toMatchObject({ status: 201, vouched_by: 'own_passkey', counts_from: null });
    // With one that works, the old one is done.
    const third = await enrollment(CFO);
    expect(third.opened.confirm).toEqual({ by: 'own_passkey', nobody: false, or_counts_from: expect.any(String) });
    await refused(third, { confirmation: await third.confirmedBy(own.passkey) });
    // Somebody whose passkey was taken away before the change has nothing to confirm with.
    const ceos = await enrollment(CEO);
    expect(ceos.opened.confirm).toEqual({ by: 'own_passkey', nobody: true, or_counts_from: expect.any(String) });
    for (const { passkey } of [stolen, own, theirs]) await refused(ceos, { confirmation: await ceos.confirmedBy(passkey) });
    expect(await ceos.send({ wait: true })).toMatchObject({ status: 201, counts_from: expect.any(String) });
  });

  it('takes none from before it that could approve nothing when it ended', async () => {
    const own = await first();
    const [unknown, late] = [await waiting(COO), await waiting(CEO)];
    hoursLater(unknown); // It counted before the change, for somebody without an authority.
    db.insert('scim_provisioning_tokens', { tenant_id: 'tenant_1', organization_id: ORG });
    const change = new Date();
    for (const each of [own, unknown, late]) credential(each)!.revoked_at = change.toISOString();
    hoursLater(late); // The CEO holds an authority, but this one still waited at the change.
    credential(late)!.revoked_at = new Date(Date.parse(credential(late)!.valid_from) - 1).toISOString();
    db.table('scim_provisioning_tokens')[0].created_at = new Date(change.getTime() - 60_000).toISOString();
    for (const user_name of [CFO, CEO, NEW, COO]) db.insert('scim_users', { id: `user:${user_name}`, tenant_id: 'tenant_1', user_name, active: true });
    // The authority of the COO was written after the change, whatever date it carries.
    authority(COO, { created_at: new Date(Date.now() + 60_000).toISOString() });
    const theirs = await enrollment(NEW);
    expect((await theirs.send()).confirm).toMatchObject({ before_directory: true, credential_ids: expect.not.arrayContaining([late.passkey.credentialId]) });
    for (const { passkey } of [unknown, late]) await refused(theirs, { confirmation: await theirs.confirmedBy(passkey) });
    const coos = await enrollment(COO);
    await refused(coos, { confirmation: await coos.confirmedBy(unknown.passkey) }); // Not even their own next one.
    expect(await theirs.send({ confirmation: await theirs.confirmedBy(own.passkey) })).toMatchObject({ status: 201, vouched_by: 'before_directory', counts_from: null });
  });

  it('takes none whose owner has lost the grant since, also not after it was granted again', async () => {
    const { own } = await connected();
    const theirs = await enrollment(NEW);
    expect((await theirs.send()).confirm).toMatchObject({ before_directory: true, credential_ids: [own.passkey.credentialId] });
    Object.assign(db.table('authorities').find((row) => row.subject_ref === CFO)!, { status: 'revoked', revoked_at: new Date().toISOString() });
    await refused(theirs, { confirmation: await theirs.confirmedBy(own.passkey) });
    authority(CFO, { authority_id: 'authority:again', created_at: new Date(Date.now() + 60_000).toISOString() });
    await refused(theirs, { confirmation: await theirs.confirmedBy(own.passkey) });
    // Not their own next one either, and the page offers no passkey that could not do it.
    const mine = await enrollment(CFO);
    expect(mine.opened.confirm).toEqual({ by: 'own_passkey', nobody: true, or_counts_from: expect.any(String) });
    await refused(mine, { confirmation: await mine.confirmedBy(own.passkey) });
    expect(await mine.send({ wait: true })).toMatchObject({ status: 201, counts_from: expect.any(String) });
  });

  it('takes none whose grant has run out since', async () => {
    const { own } = await connected();
    Object.assign(db.table('authorities').find((row) => row.subject_ref === CFO)!, { valid_to: new Date(Date.now() - 1).toISOString() });
    const theirs = await enrollment(NEW);
    expect(theirs.opened.confirm).toEqual({ by: 'colleague', nobody: true, or_counts_from: expect.any(String) });
    await refused(theirs, { confirmation: await theirs.confirmedBy(own.passkey) });
  });

  it('is not put off by many passkeys that still wait', async () => {
    const { own } = await connected();
    const later = new Date(Date.now() + 3_600_000).toISOString();
    for (let i = 0; i < 60; i += 1) {
      db.insert('approver_credentials', { organization_id: ORG, approver_id: NEW, credential_id: `waiting-${i}`, key_class: 'A', enrollment_basis: 'directory', valid_from: later, valid_to: null, revoked_at: null });
    }
    const theirs = await enrollment(COO);
    expect(theirs.opened.confirm).toEqual({ by: 'colleague', before_directory: true, nobody: false, or_counts_from: expect.any(String) });
    expect(await theirs.send({ confirmation: await theirs.confirmedBy(own.passkey) })).toMatchObject({ status: 201, vouched_by: 'before_directory' });
  });

  it('lets a passkey from before it take a waiting one away, while nothing else can', async () => {
    const { own, stolen } = await connected();
    const rogue = await waiting(CFO);
    const link = await asked(CFO);
    expect((await link.page())).toMatchObject({ status: 409, code: 'passkey_counts_later' });
    expect(await link.remove(rogue, stolen.passkey)).toMatchObject({ status: 403, code: 'passkey_cannot_remove' });
    expect(await link.remove(rogue, own.passkey)).toMatchObject({ status: 200, removed: true, removed_by: CFO });
  });

  it('hears that nothing was enrolled when those cannot be read', async () => {
    const own = await first();
    credential(own)!.revoked_at = new Date().toISOString();
    db.outages.add('scim_provisioning_tokens');
    expect(await answer(await registerOptions(request('/api/v1/approvers/webauthn/register-options', 'ep_live_enroller', { approver_id: NEW })))).toMatchObject({ status: 503 });
  });
});

describe('an organization with a directory', () => {
  beforeEach(() => {
    db.insert('scim_provisioning_tokens', { tenant_id: 'tenant_1', organization_id: ORG });
    for (const user_name of [CFO, NEW]) db.insert('scim_users', { id: `user:${user_name}`, tenant_id: 'tenant_1', user_name, active: true });
  });
  it('has the same rule: that the directory knows somebody does not say who holds the device', async () => {
    const own = await enrollment('CFO@Corp.example');
    expect(await own.send()).toMatchObject({ status: 201, approver_id: CFO, enrollment_basis: 'directory' });
    await refused(await enrollment('cfo@CORP.example'), {}, 'passkey_needs_confirmation');
    await refused(await enrollment(NEW), {}, 'passkey_needs_confirmation');
    expect(await (await enrollment(NEW)).send({ wait: true })).toMatchObject({ status: 201, enrollment_basis: 'directory', vouched_by: 'enrollment_key', counts_from: expect.any(String) });
  });
  it('offers a phone only a passkey that counts already', async () => {
    const own = await enrollment(CFO);
    await own.send();
    await waiting(NEW);
    const offered = (approverId: string) => listMobilePairingIdentityCredentials(db.client as any, { organizationId: ORG, approverId, directoryUserId: `user:${approverId}` });
    expect((await offered(CFO)).map(({ id }) => id)).toEqual([own.passkey.credentialId]);
    expect(await offered(NEW)).toEqual([]);
  });
});

describe('one key for everything', () => {
  it.each(['ep_live_both', 'ep_live_admin'])('%s enrolls an approver and asks them, as before', async (key) => {
    const own = await enrollment(CFO, { key });
    expect(await own.send()).toMatchObject({ status: 201 });
    const receipt = await answer(await createReceipt(request('/api/v1/trust-receipts', key === 'ep_live_admin' ? 'ep_live_both' : key, { action_type: 'vendor_bank_account_change', target_resource_id: 'vendor:1' })));
    expect(receipt).toMatchObject({ status: 201, decision: 'allow_with_signoff' });
    // What it cannot do is add a passkey for that approver that counts before they have seen it.
    const rogue = await enrollment(CFO, { key });
    await refused(rogue, {}, 'passkey_needs_confirmation');
    expect(await rogue.send({ wait: true })).toMatchObject({ status: 201, counts_from: expect.any(String) });
    expect((await (await asked(CFO)).page()).waiting).toMatchObject([{ credential_id: rogue.passkey.credentialId }]);
  });
});
