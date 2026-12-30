// SPDX-License-Identifier: Apache-2.0
//
// What a check, a repeated request and a lost event leave in the database: the
// real routes over a PostgreSQL database with every migration.
import crypto from 'node:crypto';

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { caller, closeDatabase, events, openDatabase, post, sql, type Caller } from './helpers/routes-on-postgres';
import { POST as issueCommit } from '@/app/api/commit/issue/route';
import { POST as checkCommit } from '@/app/api/commit/verify/route';
import { POST as revokeCommit } from '@/app/api/commit/[commitId]/revoke/route';
import { POST as initiate } from '@/app/api/handshake/route';
import { POST as present } from '@/app/api/handshake/[handshakeId]/present/route';
import { POST as checkHandshake } from '@/app/api/handshake/[handshakeId]/verify/route';
import { POST as askGate } from '@/app/api/trust/gate/route';
import { canonicalizeFinite } from '@/lib/canonical-json';
import { handshakeIssuerProofBytes, handshakePresentationHash } from '@/lib/handshake/issuer-proof';
import { claimsToCanonicalHash, normalizeClaims } from '@/lib/handshake/normalize';

const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

beforeAll(async () => { if (process.env.INTEGRATION_POSTGRES === '1') await openDatabase(); });
afterAll(closeDatabase);

/** Lets the event log refuse the events that match a condition on NEW. */
async function breakEventLog(condition = 'TRUE'): Promise<void> {
  await sql(`CREATE FUNCTION refuse_event() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN IF ${condition} THEN RAISE EXCEPTION 'no space left on device'; END IF; RETURN NEW; END $$`);
  await sql('CREATE TRIGGER refuse_event BEFORE INSERT ON protocol_events FOR EACH ROW EXECUTE FUNCTION refuse_event()');
}
const repairEventLog = () => sql('DROP FUNCTION IF EXISTS refuse_event() CASCADE');

// An answer is recorded once an hour, so no test starts when the hour is about to end.
beforeEach(async () => {
  const left = HOUR - (Date.now() % HOUR);
  if (left < 5_000) await new Promise((resolve) => { setTimeout(resolve, left); });
});

afterEach(async () => {
  vi.useRealTimers();
  if (process.env.INTEGRATION_POSTGRES === '1') await repairEventLog();
});

// ── Commits ─────────────────────────────────────────────────────────────────

async function commit(fields: Record<string, unknown> = {}): Promise<{ by: Caller; id: string }> {
  const by = await caller('issuer');
  const issued = await post(issueCommit, { action_type: 'install', entity_id: by.entity_id, ...fields }, by);
  expect(issued.http).toBe(201);
  return { by, id: issued.commit.commit_id };
}
const revoke = (id: string, by: Caller) => post(revokeCommit, { reason: 'no longer needed' }, by, { commitId: id });
const payloads = async (command: string, id: string) => (await events(command, id)).map((event) => event.payload_json);

suite('the event of a commit check', () => {
  it('is one for each answer, however often the same is asked', async () => {
    const { by, id } = await commit();
    const answers = await Promise.all(Array.from({ length: 20 }, () => post(checkCommit, { commit_id: id })));
    expect(answers.every((answer) => answer.http === 200 && answer.valid)).toBe(true);
    expect(await payloads('verify_commit', id)).toEqual([{ commit_id: id, valid: true, status: 'active', reasons: [] }]);

    await revoke(id, by);
    for (let i = 0; i < 3; i += 1) {
      expect(await post(checkCommit, { commit_id: id })).toMatchObject({ http: 200, valid: false, reasons: ['revoked'] });
    }
    expect((await payloads('verify_commit', id)).map((payload) => payload.status)).toEqual(['active', 'revoked']);
  });

  it('is a new one every hour', async () => {
    const { by, id } = await commit();
    await revoke(id, by);
    vi.useFakeTimers({ toFake: ['Date'] });
    for (const time of ['09:01', '09:59', '10:00', '10:30', '11:00']) {
      vi.setSystemTime(Date.parse(`2031-01-01T${time}:00.000Z`));
      await post(checkCommit, { commit_id: id });
    }
    expect((await events('verify_commit', id)).map((event) => event.created_at.toISOString().slice(11, 16)))
      .toEqual(['09:01', '10:00', '11:00']);
  });

  it('is needed for an answer, also when the same answer is already recorded', async () => {
    const { id } = await commit();
    await post(checkCommit, { commit_id: id });
    await breakEventLog();

    const refused = await post(checkCommit, { commit_id: id });

    expect(refused).toMatchObject({ http: 500, type: expect.stringContaining('event_persistence_failed') });
    expect(refused.valid).toBeUndefined();
  });
});

/** Gives an entity thirty receipts from ten others, all good or all bad. */
async function history(of: Caller, outcome: 'good' | 'bad'): Promise<void> {
  const [score, behavior] = outcome === 'good' ? [95, 'completed'] : [5, 'disputed'];
  for (let n = 0; n < 30; n += 1) {
    const [{ id: submitter }] = await sql(
      `INSERT INTO entities (entity_id, owner_id, display_name, entity_type, description)
       VALUES ($1, 'test', $1, 'agent', 'test') ON CONFLICT (entity_id) DO UPDATE SET description = 'test' RETURNING id`,
      [`submitter-${n % 10}`],
    );
    await sql(
      `INSERT INTO receipts (receipt_id, entity_id, submitted_by, transaction_ref, transaction_type, delivery_accuracy,
         product_accuracy, price_integrity, return_processing, agent_satisfaction, composite_score, receipt_hash,
         previous_hash, agent_behavior, submitter_score, submitter_established, provenance_tier)
       SELECT 'ep_rcpt_' || md5($1), $2, $3, $1, 'purchase', $4, $4, $4, $4, $4, $4, $1,
              (SELECT receipt_hash FROM receipts WHERE entity_id = $2 ORDER BY created_at DESC LIMIT 1), $5, 90, TRUE, 'bilateral'`,
      [crypto.randomUUID(), of.id, submitter, score, behavior],
    );
  }
}

suite('an amount with cents', () => {
  it('is issued and recorded with the commit', async () => {
    const { id } = await commit({ max_value_usd: 19.99 });
    const [event] = await events('issue_commit', id);
    expect(event.payload_json).toMatchObject({ max_value_usd: 19.99 });
    expect(event.payload_hash).toBe(crypto.createHash('sha256').update(canonicalizeFinite(event.payload_json)).digest('hex'));
    expect(await post(checkCommit, { commit_id: id })).toMatchObject({ http: 200, valid: true });
  });
});

suite('an identical request for a commit', () => {
  it('is evaluated again', async () => {
    const by = await caller('issuer');
    await history(by, 'good');
    const request = () => post(issueCommit, { action_type: 'install', entity_id: by.entity_id, policy: 'permissive' }, by);
    const first = await request();
    await revoke(first.commit.commit_id, by);
    const second = await request();
    await history(by, 'bad');
    const third = await request();

    expect([first, second, third].map((answer) => [answer.http, answer.decision])).toEqual([[201, 'allow'], [201, 'allow'], [201, 'deny']]);
    expect(await sql('SELECT status, decision FROM commits WHERE entity_id = $1 ORDER BY created_at', [by.entity_id])).toEqual([
      { status: 'revoked', decision: 'allow' }, { status: 'active', decision: 'allow' }, { status: 'active', decision: 'deny' },
    ]);
  });

  it('gets a reference of its own from the trust gate, and each can be used once', async () => {
    const by = await caller('payer');
    await history(by, 'good');
    const ask = () => post(askGate, { entity_id: by.entity_id, action: 'transact', policy: 'permissive', value_usd: 900 }, by);
    const use = (gate_ref: string) => post(issueCommit, {
      action_type: 'transact', entity_id: by.entity_id, policy: 'permissive', max_value_usd: 900, gate_ref,
    }, by);
    const [first, second] = [await ask(), await ask()];
    expect([first.decision, second.decision]).toEqual(['allow', 'allow']);
    expect(second.commit_ref).not.toBe(first.commit_ref);

    expect((await use(first.commit_ref)).http).toBe(201);
    expect(await use(first.commit_ref)).toMatchObject({ http: 403 });
    expect((await use(second.commit_ref)).http).toBe(201);
  });
});

// ── Handshakes ──────────────────────────────────────────────────────────────

const PRIVATE_PAYLOAD = { iban: 'DE89370400440532013000', name: 'Ada Example', amount: 73219 };

async function issuer() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const key_id = `issuer_${crypto.randomBytes(6).toString('hex')}`;
  await sql(
    `INSERT INTO authorities (key_id, public_key, role, valid_from) VALUES ($1, $2, 'issuer', now() - interval '1 day')`,
    [key_id, publicKey.export({ type: 'spki', format: 'der' }).toString('base64url')],
  );
  return { key_id, privateKey };
}

/** A handshake between an initiator and a verifier, with the bodies of its next requests. */
async function handshake(payload: Record<string, unknown> = PRIVATE_PAYLOAD) {
  const [by, verifier, issued] = [await caller('initiator'), await caller('verifier'), await issuer()];
  const [{ policy_id }] = await sql(
    `INSERT INTO handshake_policies (policy_key, version, name, mode, rules) VALUES ($1, 1, 'test', 'basic', $2) RETURNING policy_id`,
    [crypto.randomUUID(), {
      required_parties: { initiator: { required_claims: ['authorized_signer'], minimum_assurance: 'medium' } },
      binding: { payload_hash_required: true, nonce_required: true, expiry_minutes: 10 },
      storage: { store_raw_payload: false, store_normalized_claims: true },
    }],
  );
  const started = await post(initiate, {
    mode: 'basic', policy_id, payload, action_type: 'transact',
    parties: [
      { role: 'initiator', entity_ref: by.entity_id, assurance_level: 'medium' },
      { role: 'verifier', entity_ref: verifier.entity_id },
    ],
  }, by);
  expect(started.http).toBe(201);
  const id: string = started.handshake_id;
  const claims = { authorized_signer: true };
  const signed = handshakeIssuerProofBytes({
    handshakeId: id, partyRole: 'initiator', presentationType: 'verifiable_credential', issuerRef: issued.key_id,
    actorEntityRef: by.entity_id, disclosureMode: 'full', presentationHash: handshakePresentationHash(claims),
    canonicalClaimsHash: claimsToCanonicalHash(normalizeClaims(claims)),
  });
  const presentation = {
    party_role: 'initiator', presentation_type: 'verifiable_credential', claims, issuer_ref: issued.key_id, disclosure_mode: 'full',
    issuer_proof: {
      profile: 'EP-HANDSHAKE-ISSUER-PROOF-v1', algorithm: 'Ed25519', key_id: issued.key_id,
      signature: crypto.sign(null, signed, issued.privateKey).toString('base64url'),
    },
  };
  const question = { payload, nonce: started.binding.nonce, action_hash: started.action_hash, policy_hash: started.policy_hash };
  return {
    id, by, verifier, issued, question,
    present: () => post(present, presentation, by, { handshakeId: id }),
    check: (body: Record<string, unknown> = question) => post(checkHandshake, body, by, { handshakeId: id }),
  };
}

suite('a handshake check', () => {
  it('is answered whatever numbers the payload holds', async () => {
    const [exact, other] = [await handshake({ amount: 10.5 }), await handshake({ amount: 10.5 })];
    for (const { present: presentIt } of [exact, other]) await presentIt();
    expect(await exact.check()).toMatchObject({ http: 200, outcome: 'accepted' });
    // No handshake can be opened with a number that has lost digits, so this is not its payload.
    expect(await other.check({ ...other.question, payload: { amount: 2 ** 53 } }))
      .toMatchObject({ http: 200, outcome: 'rejected', reason_codes: ['payload_hash_mismatch'] });
  });
});

suite('the event of a handshake check', () => {
  const ACCEPTED = { outcome: 'accepted', reason_codes: [] };
  const CONSUMED = { outcome: 'rejected', reason_codes: ['binding_already_consumed'] };

  /** A route in a process of its own: nothing of the first one is in its memory. */
  async function inAnotherProcess() {
    vi.resetModules();
    return (await import('@/app/api/handshake/[handshakeId]/verify/route')).POST;
  }

  /** The answers in the event log. Fails if any table kept a value that was sent. */
  async function recorded(id: string, sent: Record<string, unknown>[]) {
    const checks = await events('verify_handshake', id);
    const text = JSON.stringify([
      checks,
      await sql(`SELECT * FROM handshake_events WHERE handshake_id = $1 AND event_type ~ '^handshake_(verified|rejected|expired)$'`, [id]),
      await sql('SELECT * FROM handshake_results WHERE handshake_id = $1', [id]),
    ]);
    for (const { payload, nonce } of sent) {
      for (const value of [nonce, ...Object.values(payload as object)]) expect(text).not.toContain(String(value));
    }
    return checks.map(({ payload_json: { handshake_id, ...answer } }) => {
      expect(handshake_id).toBe(id);
      return answer;
    });
  }

  it('holds only the answer when a handshake is accepted and checked again, here and in another process', async () => {
    const { id, by, verifier, question, present: presentIt, check } = await handshake();
    await presentIt();
    expect(await check()).toMatchObject({ http: 200, ...ACCEPTED });

    expect(await check()).toMatchObject({ http: 200, ...CONSUMED });
    const elsewhere = await inAnotherProcess();
    expect(await post(elsewhere, question, by, { handshakeId: id })).toMatchObject({ http: 200, ...CONSUMED });
    // Another payload and another party change nothing about what is kept.
    const other = { payload: { iban: 'FR7630006000011234567890189' }, nonce: 'n'.repeat(64) };
    expect(await check(other)).toMatchObject({ http: 200, ...CONSUMED });
    expect(await post(elsewhere, question, verifier, { handshakeId: id })).toMatchObject({ http: 200, ...CONSUMED });

    // One event for each party that heard the same refusal.
    expect(await recorded(id, [question, other])).toEqual([ACCEPTED, CONSUMED, CONSUMED]);
  });

  it('holds only the answer when several checks arrive at once', async () => {
    const { id, question, present: presentIt, check } = await handshake();
    await presentIt();
    const answers = await Promise.all(Array.from({ length: 6 }, () => check()));
    expect(answers.filter((answer) => answer.outcome === 'accepted')).toHaveLength(1);
    // The rest lost the race, or found the handshake no longer open.
    expect(answers.every((answer) => answer.http === 409 || ['accepted', 'rejected'].includes(answer.outcome))).toBe(true);

    expect(new Set((await recorded(id, [question])).map((answer) => answer.outcome))).toContain('accepted');
  });

  it('holds only the answer when a handshake is rejected', async () => {
    const { id, question, present: presentIt, check } = await handshake();
    await presentIt();
    const wrong = { ...question, payload: { iban: 'FR7630006000011234567890189' }, nonce: 'n'.repeat(64) };
    const reason_codes = ['nonce_mismatch', 'payload_hash_mismatch'];
    expect(await check(wrong)).toMatchObject({ http: 200, outcome: 'rejected', reason_codes });
    // A rejected handshake is final. Asking again is a conflict, not an answer.
    expect((await check()).http).toBe(409);

    expect(await recorded(id, [question, wrong])).toEqual([{ outcome: 'rejected', reason_codes }]);
  });

  it('holds only the answer when a handshake has expired', async () => {
    const { id, question, present: presentIt, check } = await handshake();
    await presentIt();
    await sql(`UPDATE handshake_bindings SET expires_at = now() - interval '1 second' WHERE handshake_id = $1`, [id]);
    const [late, expired] = ['rejected', 'expired'].map((outcome) => ({ outcome, reason_codes: ['binding_expired'] }));
    // The clock of this server is a minute behind. The database knows better.
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() - MINUTE });
    expect(await check()).toMatchObject({ http: 200, ...late });
    vi.useRealTimers();
    expect(await check()).toMatchObject({ http: 200, ...expired });

    expect(await recorded(id, [question])).toEqual([late, expired]);
  });
});
