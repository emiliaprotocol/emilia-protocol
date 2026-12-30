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
import { POST as delegate } from '@/app/api/delegations/create/route';
import { POST as fileDispute } from '@/app/api/disputes/file/route';
import { POST as respondToDispute } from '@/app/api/disputes/respond/route';
import { POST as withdrawDispute } from '@/app/api/disputes/withdraw/route';
import { POST as initiate } from '@/app/api/handshake/route';
import { POST as present } from '@/app/api/handshake/[handshakeId]/present/route';
import { POST as revokeHandshake } from '@/app/api/handshake/[handshakeId]/revoke/route';
import { POST as checkHandshake } from '@/app/api/handshake/[handshakeId]/verify/route';
import { POST as autoSubmit } from '@/app/api/receipts/auto-submit/route';
import { POST as submitReceipt } from '@/app/api/receipts/submit/route';
import { POST as useSignoff } from '@/app/api/signoff/[challengeId]/consume/route';
import { POST as denySignoff } from '@/app/api/signoff/[challengeId]/deny/route';
import { POST as trustGate } from '@/app/api/trust/gate/route';
import { canonicalizeFinite } from '@/lib/canonical-json';
import { handshakeIssuerProofBytes, handshakePresentationHash } from '@/lib/handshake/issuer-proof';
import { claimsToCanonicalHash, normalizeClaims } from '@/lib/handshake/normalize';
import { COMMAND_TYPES, protocolWrite, _internals } from '@/lib/protocol-write';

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
/** Every server process has a cache of its own, and it forgets after ten minutes. */
const onAnotherServer = () => _internals._idempotencyCache.clear();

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

suite('an input that cannot be recorded', () => {
  const count = async (table: string) => (await sql(`SELECT count(*)::int AS n FROM ${table}`))[0].n;

  it('is refused for an amount that is no number, before the issue is recorded', async () => {
    const by = await caller('issuer');
    const [events, commits] = [await count('protocol_events'), await count('commits')];
    for (const max_value_usd of ['19.99', 'much', true, -1, [5], {}]) {
      expect(await post(issueCommit, { action_type: 'install', entity_id: by.entity_id, max_value_usd }, by))
        .toMatchObject({ http: 400, type: expect.stringContaining('invalid_max_value_usd') });
    }
    expect([await count('protocol_events'), await count('commits')]).toEqual([events, commits]);
    expect(await post(issueCommit, { action_type: 'install', entity_id: by.entity_id, max_value_usd: 0 }, by)).toMatchObject({ http: 201 });
  });

  it('is refused for the character U+0000, before anything is stored', async () => {
    const [by, policy_id] = [await caller('issuer'), await policyFor()];
    const stored = async () => [await count('protocol_events'), await count('commits'), await count('handshakes')];
    const before = await stored();

    // PostgreSQL stores no U+0000 in JSON, so the event could not hold these inputs.
    for (const context of [{ note: 'a\u0000b' }, { 'a\u0000b': 1 }, { list: [{ deep: '\u0000' }] }]) {
      expect(await post(issueCommit, { action_type: 'install', entity_id: by.entity_id, context }, by))
        .toMatchObject({ http: 400, type: expect.stringContaining('validation_error') });
    }
    const refused = await post(initiate, {
      mode: 'basic', policy_id, payload: PRIVATE_PAYLOAD, action_type: 'transact', resource_ref: 'invoice\u0000',
      parties: [{ role: 'initiator', entity_ref: by.entity_id }, { role: 'verifier', entity_ref: 'any-verifier' }],
    }, by);
    expect(refused).toMatchObject({ http: 400 });
    expect(JSON.stringify(refused)).toContain('U+0000');
    expect(await stored()).toEqual(before);
  });
});

/** A payment that the trust gate has to allow first, and the commit that is made from its decision. */
const askGate = (by: Caller) => post(trustGate, { entity_id: by.entity_id, action: 'transact', policy: 'permissive', value_usd: 900 }, by);
const useGate = (gate_ref: string, by: Caller) => post(issueCommit, {
  action_type: 'transact', entity_id: by.entity_id, policy: 'permissive', max_value_usd: 900, gate_ref,
}, by);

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
    const [first, second] = [await askGate(by), await askGate(by)];
    expect([first.decision, second.decision]).toEqual(['allow', 'allow']);
    expect(second.commit_ref).not.toBe(first.commit_ref);

    expect((await useGate(first.commit_ref, by)).http).toBe(201);
    expect(await useGate(first.commit_ref, by)).toMatchObject({ http: 403 });
    expect((await useGate(second.commit_ref, by)).http).toBe(201);
  });
});

suite('the revocation of a commit', () => {
  it('is refused when the commit was used a moment before', async () => {
    const { by, id } = await commit();
    // Another transaction has used the commit, but nobody can see that yet.
    await sql('BEGIN');
    await sql(`UPDATE commits SET status = 'fulfilled', fulfilled_at = now() WHERE commit_id = $1`, [id]);
    const answer = revoke(id, by);
    await vi.waitFor(async () => expect(await sql(
      'SELECT pid FROM pg_catalog.pg_locks WHERE NOT granted AND pg_backend_pid() = ANY (pg_catalog.pg_blocking_pids(pid))',
    )).toHaveLength(1));
    await sql('COMMIT');

    expect(await answer).toMatchObject({ http: 409, type: expect.stringContaining('invalid_state_transition') });
    expect(await sql('SELECT status, revoked_at FROM commits WHERE commit_id = $1', [id])).toEqual([{ status: 'fulfilled', revoked_at: null }]);
    expect(await events('revoke_commit', id)).toEqual([]);
  });

  it('is refused for a gate decision that was already used, and names the commit to revoke', async () => {
    const by = await caller('payer');
    await history(by, 'good');
    const { commit_ref } = await askGate(by);
    const { commit: { commit_id } } = await useGate(commit_ref, by);

    expect(await revoke(commit_ref, by)).toMatchObject({
      http: 409, type: expect.stringContaining('gate_already_consumed'), detail: expect.stringContaining(commit_id),
    });
    expect(await events('revoke_commit', commit_ref)).toEqual([]);

    expect(await revoke(commit_id, by)).toMatchObject({ http: 200, status: 'revoked' });
    expect(await post(checkCommit, { commit_id })).toMatchObject({ valid: false, reasons: ['revoked'] });
  });

  it('ends a gate decision that was not used yet', async () => {
    const by = await caller('payer');
    await history(by, 'good');
    const { commit_ref } = await askGate(by);
    expect(await revoke(commit_ref, by)).toMatchObject({ http: 200, status: 'revoked' });
    expect(await useGate(commit_ref, by)).toMatchObject({ http: 403 });
  });

  it('ends a gate decision that another commit only names', async () => {
    const by = await caller('payer');
    await history(by, 'good');
    const { commit_ref } = await askGate(by);

    // Only the commit that used the decision up carries its id. A caller cannot write it.
    for (const named of [{ context: { gate_ref: commit_ref, note: 'kept' } }, { gate_ref: commit_ref }]) {
      const made = await post(issueCommit, { action_type: 'install', entity_id: by.entity_id, policy: 'permissive', ...named }, by);
      expect(made).toMatchObject({ http: 201 });
      expect(await sql('SELECT context FROM commits WHERE commit_id = $1', [made.commit.commit_id]))
        .toEqual([{ context: 'context' in named ? { note: 'kept' } : {} }]);
    }

    expect(await revoke(commit_ref, by)).toMatchObject({ http: 200, status: 'revoked' });
    expect(await useGate(commit_ref, by)).toMatchObject({ http: 403 });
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

type Rules = Record<string, unknown>;

/** A policy that asks every party for a claim and a level, and for a signoff if there are rules for one. */
async function policyFor({ signoff, minimum_assurance = 'medium' }: { signoff?: Rules; minimum_assurance?: string } = {}): Promise<string> {
  const required = { required_claims: ['authorized_signer'], minimum_assurance };
  const [{ policy_id }] = await sql(
    `INSERT INTO handshake_policies (policy_key, version, name, mode, rules) VALUES ($1, 1, 'test', $2, $3) RETURNING policy_id`,
    [crypto.randomUUID(), signoff ? 'mutual' : 'basic', {
      required_parties: { initiator: required, ...(signoff ? { responder: required } : {}) },
      binding: { payload_hash_required: true, nonce_required: true, expiry_minutes: 10 },
      storage: { store_raw_payload: false, store_normalized_claims: true },
      ...(signoff ? { accountable_signoff: signoff } : {}),
    }],
  );
  return policy_id;
}

interface Setup {
  payload?: Rules;
  /** Rules for a signoff: the other party responds and has to approve. */
  signoff?: Rules;
  minimum_assurance?: string;
  /** A policy that the migrations bring along, for two parties that both present. */
  policy_key?: string;
  /** What the party in a role claims, and the level that the initiator states for it. */
  claims?: (role: string) => Rules;
  level?: (role: string) => string | undefined;
}

/** A handshake that an initiator opened, with the bodies of its next requests. */
async function handshake({
  payload = PRIVATE_PAYLOAD, signoff, minimum_assurance, policy_key, claims = () => ({ authorized_signer: true }), level = () => 'medium',
}: Setup = {}) {
  const [by, other, issued] = [await caller('initiator'), await caller('other'), await issuer()];
  const [policy_id, mode, second] = policy_key
    ? [(await sql('SELECT policy_id FROM handshake_policies WHERE policy_key = $1', [policy_key]))[0].policy_id, 'mutual', 'responder']
    : [await policyFor({ signoff, minimum_assurance }), ...(signoff ? ['mutual', 'responder'] : ['basic', 'verifier'])];
  const started = await post(initiate, {
    mode, policy_id, payload, action_type: 'transact',
    parties: [
      { role: 'initiator', entity_ref: by.entity_id, assurance_level: level('initiator') },
      { role: second, entity_ref: other.entity_id, assurance_level: level(second) },
    ],
  }, by);
  expect(started.http).toBe(201);
  const id: string = started.handshake_id;
  const presentation = (as: Caller, party_role: string) => {
    const claimed = claims(party_role);
    const signed = handshakeIssuerProofBytes({
      handshakeId: id, partyRole: party_role, presentationType: 'verifiable_credential', issuerRef: issued.key_id,
      actorEntityRef: as.entity_id, disclosureMode: 'full', presentationHash: handshakePresentationHash(claimed),
      canonicalClaimsHash: claimsToCanonicalHash(normalizeClaims(claimed)),
    });
    return {
      party_role, presentation_type: 'verifiable_credential', claims: claimed, issuer_ref: issued.key_id, disclosure_mode: 'full',
      issuer_proof: {
        profile: 'EP-HANDSHAKE-ISSUER-PROOF-v1', algorithm: 'Ed25519', key_id: issued.key_id,
        signature: crypto.sign(null, signed, issued.privateKey).toString('base64url'),
      },
    };
  };
  const question = { payload, nonce: started.binding.nonce, action_hash: started.action_hash, policy_hash: started.policy_hash };
  return {
    id, by, other, issued, question, binding_hash: started.binding.binding_hash as string,
    present: (as = by, role = 'initiator') => post(present, presentation(as, role), as, { handshakeId: id }),
    check: (body: Record<string, unknown> = question) => post(checkHandshake, body, by, { handshakeId: id }),
  };
}

suite('the idempotency key of a handshake', () => {
  const open = (policy_id: string, by: Caller, idempotency_key: string) => post(initiate, {
    mode: 'basic', policy_id, payload: PRIVATE_PAYLOAD, action_type: 'transact', idempotency_key,
    parties: [{ role: 'initiator', entity_ref: by.entity_id }, { role: 'verifier', entity_ref: 'any-verifier' }],
  }, by);

  it('belongs to the caller: the same key of somebody else is another key', async () => {
    const [policy_id, first, second] = [await policyFor(), await caller('company'), await caller('company')];
    const key = `order-${crypto.randomInt(1e6)}`;
    const [ofFirst, ofSecond] = [await open(policy_id, first, key), await open(policy_id, second, key)];

    expect([ofFirst.http, ofSecond.http]).toEqual([201, 201]);
    expect(ofSecond.handshake_id).not.toBe(ofFirst.handshake_id);
    expect(JSON.stringify(ofSecond)).not.toContain(first.entity_id);
    expect(JSON.stringify(ofSecond)).not.toContain(ofFirst.binding.nonce);
    for (const [by, answer] of [[first, ofFirst], [second, ofSecond]] as const) {
      expect(await open(policy_id, by, key)).toMatchObject({ http: 201, idempotent: true, handshake_id: answer.handshake_id });
    }
  });

  it('gives a repeated request all it needs to go on', async () => {
    const [policy_id, by] = [await policyFor(), await caller('company')];
    const first = await open(policy_id, by, 'one');
    const again = await open(policy_id, by, 'one');
    for (const field of ['handshake_id', 'mode', 'policy_id', 'policy_version_number', 'status', 'action_hash', 'policy_hash']) {
      expect([field, again[field]]).toEqual([field, first[field]]);
      expect(first[field]).toBeTruthy();
    }
    expect(again.binding).toMatchObject({ nonce: first.binding.nonce, binding_hash: first.binding.binding_hash });
    expect(await events('initiate_handshake', first.handshake_id)).toHaveLength(1);
  });

  it('opens one handshake for requests that arrive at once, whatever the length of the key', async () => {
    const [policy_id, by] = [await policyFor(), await caller('company')];
    const key = crypto.randomBytes(8192).toString('base64');
    const answers = await Promise.all(Array.from({ length: 6 }, () => open(policy_id, by, key)));
    expect(answers.map((answer) => answer.http)).toEqual(Array(6).fill(201));
    expect(new Set(answers.map((answer) => answer.handshake_id)).size).toBe(1);
    expect(await sql(
      `SELECT count(*)::int AS opened FROM handshake_parties WHERE entity_ref = $1 AND party_role = 'initiator'`, [by.entity_id],
    )).toEqual([{ opened: 1 }]);
  });
});

suite('a handshake check', () => {
  it('is answered whatever numbers the payload holds', async () => {
    const [exact, other] = [await handshake({ payload: { amount: 10.5 } }), await handshake({ payload: { amount: 10.5 } })];
    for (const { present: presentIt } of [exact, other]) await presentIt();
    expect(await exact.check()).toMatchObject({ http: 200, outcome: 'accepted' });
    // No handshake can be opened with a number that has lost digits, so this is not its payload.
    expect(await other.check({ ...other.question, payload: { amount: 2 ** 53 } }))
      .toMatchObject({ http: 200, outcome: 'rejected', reason_codes: ['payload_hash_mismatch'] });
  });

  it.each([
    ['was revoked', `status = 'revoked', revoked_at = now()`, 'rejected', ['issuer_revoked_initiator']],
    ['has expired', `valid_to = now() - interval '1 second'`, 'partial', []],
  ])('does not accept a presentation whose issuer %s after it was made', async (_when, change, outcome, reasons) => {
    const { id, issued, present: presentIt, check } = await handshake();
    expect(await presentIt()).toMatchObject({ verified: true });
    await sql(`UPDATE authorities SET ${change} WHERE key_id = $1`, [issued.key_id]);

    const answer = await check();
    expect(answer).toMatchObject({ http: 200, outcome });
    expect(answer.reason_codes.sort()).toEqual(['assurance_not_met_initiator', ...reasons, 'unverified_presentation_initiator']);
    expect(await sql('SELECT status FROM handshakes WHERE handshake_id = $1', [id])).toEqual([{ status: 'rejected' }]);
  });

  it('is not answered while the issuers cannot be looked up, and can be repeated', async () => {
    const { present: presentIt, check } = await handshake();
    await presentIt();
    await sql('REVOKE SELECT ON authorities FROM service_role');
    try {
      expect((await check()).http).toBe(500);
    } finally {
      await sql('GRANT SELECT ON authorities TO service_role');
    }
    expect(await check()).toMatchObject({ http: 200, outcome: 'accepted' });
  });
});

suite('the policy for counterparties of high value', () => {
  /** What migration 036 asks of each party. */
  const ASKED: Record<string, { claims: Rules; level?: string }> = {
    initiator: { claims: { legal_entity: 'Acme Ltd', authorized_signer: true }, level: 'high' },
    responder: { claims: { legal_name: 'Shop GmbH', sanctions_screened: true }, level: 'substantial' },
  };
  async function checked(parties = ASKED) {
    const { other, present: presentIt, check } = await handshake({
      policy_key: 'mutual_counterparty_high_value_v1', payload: {},
      claims: (role) => parties[role].claims, level: (role) => parties[role].level,
    });
    expect([await presentIt(), await presentIt(other, 'responder')]).toMatchObject([{ verified: true }, { verified: true }]);
    const { http, outcome, reason_codes } = await check();
    return { http, outcome, reason_codes: reason_codes.sort() };
  }

  it('accepts two parties that have the claims and the levels', async () => {
    expect(await checked()).toEqual({ http: 200, outcome: 'accepted', reason_codes: [] });
  });

  it.each([false, 'no', '0', 0, null, ' '])('does not accept a counterparty with sanctions_screened: %j', async (sanctions_screened) => {
    const { initiator, responder } = ASKED;
    expect(await checked({ initiator, responder: { ...responder, claims: { legal_name: 'Shop GmbH', sanctions_screened } } }))
      .toEqual({ http: 200, outcome: 'rejected', reason_codes: ['policy_claims_missing_responder'] });
  });

  it.each([undefined, 'low'])('does not accept parties with the level %s', async (level) => {
    const { initiator: { claims }, responder } = ASKED;
    expect(await checked({ initiator: { claims, level }, responder: { ...responder, level } })).toEqual({
      http: 200, outcome: 'partial', reason_codes: ['policy_assurance_below_minimum_initiator', 'policy_assurance_below_minimum_responder'],
    });
  });

  it('is stricter than one that asks for the lowest level: that one accepts a party without a level', async () => {
    const { present: presentIt, check } = await handshake({ level: () => undefined, minimum_assurance: 'low' });
    await presentIt();
    expect(await check()).toMatchObject({ http: 200, outcome: 'accepted' });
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
    const { id, by, other: verifier, question, present: presentIt, check } = await handshake();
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

  it('is one event however the id of the handshake is written', async () => {
    const { id, by, question, present: presentIt, check } = await handshake();
    await presentIt();
    expect(await check()).toMatchObject({ http: 200, ...ACCEPTED });

    // PostgreSQL reads all of these as the same UUID.
    const elsewhere = await inAnotherProcess();
    const hex = id.replace(/-/g, '');
    for (const written of [id, id.toUpperCase(), `{${id}}`, hex, hex.toUpperCase(), hex.match(/.{4}/g)!.join('-')]) {
      expect(await post(elsewhere, question, by, { handshakeId: written })).toMatchObject({ http: 200, ...CONSUMED, handshake_id: id });
    }
    expect(await recorded(id, [question])).toEqual([ACCEPTED, CONSUMED]);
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

// ── Signoffs ────────────────────────────────────────────────────────────────

/** An accepted handshake whose action the other party has to approve. No route asks for that today. */
async function toApprove() {
  const organization_id = `org-${crypto.randomUUID()}`;
  const shake = await handshake({
    signoff: {
      required: true, accountable_role: 'responder', authority_class: 'approver', organization_id, required_assurance: 'substantial',
      allowed_methods: ['passkey'], action_types: ['transact'], max_ttl_seconds: 600,
    },
  });
  const { id, by, other: human } = shake;
  const [{ authority_id }] = await sql(
    `INSERT INTO authorities (key_id, public_key, role, valid_from, organization_id, subject_type, subject_ref)
     VALUES ($1, '-', 'approver', now() - interval '1 day', $2, 'human_approver', $3) RETURNING authority_id`,
    [`approver_${crypto.randomUUID()}`, organization_id, human.entity_id],
  );
  await shake.present();
  await shake.present(human, 'responder');
  expect(await shake.check()).toMatchObject({ outcome: 'accepted' });
  // create_handshake_atomic leaves this column empty, and without it no challenge can be issued.
  await sql(`UPDATE handshake_bindings AS b SET policy_hash = h.policy_hash FROM handshakes AS h
              WHERE h.handshake_id = b.handshake_id AND h.handshake_id = $1`, [id]);

  const request = {
    type: COMMAND_TYPES.SIGNOFF_CHALLENGE_ISSUE, actor: { entity_id: by.entity_id },
    input: { handshakeId: id, bindingHash: shake.binding_hash, expiresAt: new Date(Date.now() + 9 * MINUTE).toISOString() },
  };
  const approval = async (challenge_id: string) => {
    const [{ evidence_id }] = await sql(
      `INSERT INTO signoff_ceremony_evidence (challenge_id, human_entity_ref, authority_id, auth_method, assurance_level, channel, evidence_hash, verified_at, expires_at)
       VALUES ($1, $2, $3, 'passkey', 'substantial', 'web', 'sha256:test', now(), now() + interval '9 minutes 30 seconds') RETURNING evidence_id`,
      [challenge_id, human.entity_id, authority_id],
    );
    return {
      type: COMMAND_TYPES.SIGNOFF_ATTEST, actor: { entity_id: human.entity_id },
      input: {
        challengeId: challenge_id, humanEntityRef: human.entity_id, authMethod: 'passkey', assuranceLevel: 'substantial',
        channel: 'web', ceremonyEvidenceId: evidence_id,
      },
    };
  };
  return { id, by, human, ask: () => protocolWrite(request), approval };
}

// ── Repeats ─────────────────────────────────────────────────────────────────

suite('a presentation', () => {
  it('is a conflict for a finished handshake, and a mistake for an id that is no UUID', async () => {
    const [checked, revoked] = [await handshake({ level: () => undefined }), await handshake()];
    expect(await checked.check()).toMatchObject({ http: 200, outcome: 'rejected' });
    await post(revokeHandshake, { reason: 'changed plans' }, revoked.by, { handshakeId: revoked.id });
    for (const { present: presentIt } of [checked, revoked]) {
      expect(await presentIt()).toMatchObject({ http: 409, error: { code: 'EP-3003' } });
    }

    const { by } = checked;
    const presentation = { party_role: 'initiator', presentation_type: 'self_asserted', claims: { legal_name: 'Acme Ltd' } };
    expect(await post(present, presentation, by, { handshakeId: 'not-an-id' })).toMatchObject({ http: 400, error: { code: 'EP-2001' } });
    expect(await post(present, presentation, by, { handshakeId: crypto.randomUUID() })).toMatchObject({ http: 403 });
  });
});

suite('a request that is sent again', () => {
  const count = async (table: string, column: string, value: string) => (
    (await sql(`SELECT count(*)::int AS n FROM ${table} WHERE ${column} = $1`, [value]))[0].n
  );

  it('does not add a second presentation', async () => {
    const { id, present: presentIt } = await handshake();
    expect(await presentIt()).toMatchObject({ http: 201, verified: true });
    for (const elsewhere of [() => undefined, onAnotherServer]) {
      elsewhere();
      expect(await presentIt()).toMatchObject({ http: 409, error: { code: 'EP-3003', detail: expect.stringContaining('already presented') } });
    }
    expect(await count('handshake_presentations', 'handshake_id', id)).toBe(1);
    expect(await events('add_presentation', id)).toHaveLength(1);
  });

  it.each([
    ['submit', (body: object, by: Caller) => post(submitReceipt, body, by), (answer: any) => answer.receipt.receipt_id],
    ['auto-submit', (body: object, by: Caller) => post(autoSubmit, { receipts: [body] }, by), (answer: any) => answer.receipt_ids[0]],
  ])('finds the receipt that is already stored (%s)', async (_route, send, idOf) => {
    const [by, shop] = [await caller('buyer'), await caller('shop')];
    const body = { entity_id: shop.entity_id, transaction_type: 'purchase', transaction_ref: crypto.randomUUID(), agent_behavior: 'completed' };
    const [first, second] = [await send(body, by), await send(body, by)];
    onAnotherServer();
    const third = await send(body, by);

    expect(new Set([first, second, third].map((answer) => answer.http)).size).toBe(1);
    expect(new Set([first, second, third].map(idOf))).toEqual(new Set([expect.stringMatching(/^ep_rcpt_/)]));
    expect(await count('receipts', 'entity_id', shop.id)).toBe(1);
    expect(await count('protocol_events', 'aggregate_id', idOf(first))).toBe(1);
  });

  it('opens a new dispute once the first one was withdrawn, and is a conflict while one is active', async () => {
    const [by, shop, filer] = [await caller('buyer'), await caller('shop'), await caller('filer')];
    const { receipt } = await post(submitReceipt, {
      entity_id: shop.entity_id, transaction_type: 'purchase', transaction_ref: crypto.randomUUID(), agent_behavior: 'completed',
    }, by);
    const file = () => post(fileDispute, { receipt_id: receipt.receipt_id, reason: 'fraudulent_receipt' }, filer);

    const first = await file();
    expect(first).toMatchObject({ http: 201, status: 'open' });
    expect(await file()).toMatchObject({ http: 409, existing_dispute: first.dispute_id });
    expect(await post(withdrawDispute, { dispute_id: first.dispute_id }, filer)).toMatchObject({ http: 200, status: 'withdrawn' });

    const second = await file();
    expect(second).toMatchObject({ http: 201, status: 'open' });
    expect(second.dispute_id).not.toBe(first.dispute_id);
    const response = { dispute_id: second.dispute_id, response: 'It was delivered.', evidence: { parcel: 'delivered' } };
    expect(await post(respondToDispute, response, by)).toMatchObject({ http: 200, status: 'under_review' });
    expect(await file()).toMatchObject({ http: 409, existing_dispute: second.dispute_id });

    expect(await sql('SELECT dispute_id, status FROM disputes WHERE receipt_id = $1 ORDER BY created_at', [receipt.receipt_id])).toEqual([
      { dispute_id: first.dispute_id, status: 'withdrawn' }, { dispute_id: second.dispute_id, status: 'under_review' },
    ]);
  });

  it('does not ask for an approval twice, nor again after a denial', async () => {
    const { ask, human } = await toApprove();
    const { challenge_id } = await ask();
    await expect(ask()).rejects.toMatchObject({ status: 409, code: 'CHALLENGE_ALREADY_ISSUED', message: expect.stringContaining(challenge_id) });
    await protocolWrite({ type: COMMAND_TYPES.SIGNOFF_DENY, actor: { entity_id: human.entity_id }, input: { challengeId: challenge_id, reason: 'no' } });
    await expect(ask()).rejects.toMatchObject({ status: 409, code: 'ACTION_DENIED' });
  });

  it('asks for an approval again once the first challenge has expired', async () => {
    const { ask } = await toApprove();
    const { challenge_id } = await ask();
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 10 * MINUTE });
    expect((await ask()).challenge_id).not.toBe(challenge_id);
  });

  it('does not approve twice, nor again after the approval was revoked', async () => {
    const { ask, approval, human } = await toApprove();
    const approve = await approval((await ask()).challenge_id);
    const { signoff_id } = await protocolWrite(approve);
    await expect(protocolWrite(approve)).rejects.toMatchObject({ status: 409, code: 'INVALID_CHALLENGE_STATE' });
    await protocolWrite({
      type: COMMAND_TYPES.SIGNOFF_ATTESTATION_REVOKE, actor: { entity_id: human.entity_id }, input: { attestation_id: signoff_id, reason: 'mistake' },
    });
    await expect(protocolWrite(approve)).rejects.toMatchObject({ status: 409, code: 'INVALID_CHALLENGE_STATE' });
    await expect(ask()).rejects.toMatchObject({ status: 409 });
  });
});

suite('the refusal of a repeat has a status of its own', () => {
  it('when a signoff was already used', async () => {
    const { by, human, ask, approval } = await toApprove();
    const { signoff_id } = await protocolWrite(await approval((await ask()).challenge_id));
    const use = (as: Caller) => post(useSignoff, { executionRef: 'payment-1' }, as, { challengeId: signoff_id });
    expect(await use(by)).toMatchObject({ http: 403, type: expect.stringContaining('/errors/forbidden') });
    expect(await use(human)).toMatchObject({ http: 201 });
    expect(await use(human)).toMatchObject({ http: 409, type: expect.stringContaining('/errors/invalid_attestation_state') });
  });

  it('when an action was already denied', async () => {
    const { ask, human } = await toApprove();
    const { challenge_id } = await ask();
    const deny = () => post(denySignoff, { reason: 'no' }, human, { challengeId: challenge_id });
    expect(await deny()).toMatchObject({ http: 200, status: 'denied' });
    expect(await deny()).toMatchObject({ http: 409, type: expect.stringContaining('/errors/invalid_state_for_denial') });
  });

  it('when a handshake was already revoked', async () => {
    const { id, by } = await handshake();
    const end = () => post(revokeHandshake, { reason: 'changed plans' }, by, { handshakeId: id });
    expect(await end()).toMatchObject({ http: 200, status: 'revoked' });
    onAnotherServer();
    expect(await end()).toMatchObject({ http: 409, type: expect.stringContaining('/errors/invalid_state') });
  });

  it('when a revoked handshake is checked, unless it was accepted before', async () => {
    const [open, accepted] = [await handshake(), await handshake()];
    await accepted.present();
    expect(await accepted.check()).toMatchObject({ outcome: 'accepted' });
    for (const { id, by } of [open, accepted]) await post(revokeHandshake, { reason: 'changed plans' }, by, { handshakeId: id });

    expect(await open.check()).toMatchObject({ http: 409, error: { code: 'EP-3003' } });
    expect(await accepted.check()).toMatchObject({ http: 200, outcome: 'rejected', reason_codes: ['binding_already_consumed'] });
  });
});

// ── Lost events ─────────────────────────────────────────────────────────────

suite('a change whose event cannot be recorded', () => {
  const lost = (where: string) => ({
    http: 500,
    type: expect.stringContaining('event_persistence_failed'),
    detail: expect.stringMatching(new RegExp(`The change may have been made\\. Look it up before you try again: GET ${where}$`)),
  });

  it('stands, and the error of a revoked commit says where to look it up', async () => {
    const { by, id } = await commit();
    await breakEventLog();
    const answer = await revoke(id, by);
    expect(answer).toMatchObject(lost(`/api/commit/${id}`));
    expect(answer.detail).not.toContain('no space left on device');
    expect(await sql('SELECT status FROM commits WHERE commit_id = $1', [id])).toEqual([{ status: 'revoked' }]);
  });

  it('stands, and the error of a revoked handshake says where to look it up', async () => {
    const { id, by } = await handshake();
    await breakEventLog();
    expect(await post(revokeHandshake, { reason: 'changed plans' }, by, { handshakeId: id })).toMatchObject(lost(`/api/handshake/${id}`));
    expect(await sql('SELECT status FROM handshakes WHERE handshake_id = $1', [id])).toEqual([{ status: 'revoked' }]);
  });

  it('stands, and the error of a stored receipt says where to look it up', async () => {
    const [by, shop] = [await caller('buyer'), await caller('shop')];
    const body = { entity_id: shop.entity_id, transaction_type: 'purchase', transaction_ref: crypto.randomUUID(), agent_behavior: 'completed' };
    await breakEventLog();
    const answer = await post(submitReceipt, body, by);
    const batch = await post(autoSubmit, { receipts: [{ ...body, transaction_ref: crypto.randomUUID() }] }, by);
    expect(answer).toMatchObject(lost('/api/verify/ep_rcpt_\\w+'));
    expect(batch.db_errors).toMatchObject([{ reason: lost('/api/verify/ep_rcpt_\\w+').detail }]);

    await repairEventLog();
    const again = await post(submitReceipt, body, by);
    expect(again.http).toBe(201);
    expect(answer.detail).toContain(again.receipt.receipt_id);
  });

  it('is not made when the event comes first', async () => {
    const by = await caller('issuer');
    await breakEventLog();
    await expect(protocolWrite({
      type: COMMAND_TYPES.ISSUE_COMMIT, actor: by, input: { action_type: 'install', entity_id: by.entity_id },
    })).rejects.toMatchObject({ code: 'EVENT_PERSISTENCE_FAILED', message: expect.stringMatching(/Nothing was changed\.$/) });
    expect(await sql('SELECT * FROM commits WHERE entity_id = $1', [by.entity_id])).toEqual([]);
  });
});

// ── Delegations ─────────────────────────────────────────────────────────────

suite('the signal about the person who delegated', () => {
  const signals = (person: Caller) => sql(
    `SELECT agent_entity_id, receipt_id, outcome_positive FROM principal_delegation_signals
      WHERE principal_id = $1 ORDER BY created_at`, [person.entity_id],
  );
  const delegation = async (from: Caller, to: Caller): Promise<string> => {
    const created = await post(delegate, { agent_entity_id: to.entity_id, scope: ['purchase'] }, from);
    expect(created.http).toBe(201);
    return created.delegation_id;
  };
  /** A receipt about somebody. The one who submits it says that it acted for the person. */
  const submit = async (by: Caller, about: Caller, person: Caller, delegation_id: string, transaction_ref: string = crypto.randomUUID()) => {
    const stored = await post(submitReceipt, {
      entity_id: about.entity_id, transaction_type: 'purchase', transaction_ref, agent_behavior: 'abandoned',
      delegation_id, context: { principal_id: person.entity_id },
    }, by);
    expect(stored.http).toBe(201);
    return stored.receipt.receipt_id as string;
  };

  it('is written once for each receipt', async () => {
    const [person, agent, shop] = [await caller('person'), await caller('agent'), await caller('shop')];
    const id = await delegation(person, agent);
    const reference = crypto.randomUUID();
    const repeated = [];
    for (let n = 0; n < 6; n += 1) repeated.push(await submit(agent, shop, person, id, reference));
    const last = await submit(agent, shop, person, id);

    await vi.waitFor(async () => expect((await signals(person)).at(-1)?.receipt_id).toBe(last));
    expect(await signals(person)).toEqual([repeated[0], last].map((receipt_id) => (
      { agent_entity_id: agent.entity_id, receipt_id, outcome_positive: false }
    )));
    expect(new Set(repeated).size).toBe(1);
  });

  it('is not written unless the delegation is valid now and names both of them', async () => {
    const [person, agent, shop, stranger] = [await caller('person'), await caller('agent'), await caller('shop'), await caller('stranger')];
    const [revoked, expired] = [await delegation(person, agent), await delegation(person, agent)];
    await sql(`UPDATE delegations SET status = 'revoked' WHERE delegation_id = $1`, [revoked]);
    await sql(`UPDATE delegations SET expires_at = now() - interval '1 second' WHERE delegation_id = $1`, [expired]);
    const others = [await delegation(stranger, agent), await delegation(person, stranger)];
    for (const id of ['ep_dlg_unknown', revoked, expired, ...others]) await submit(agent, shop, person, id);
    // The delegation of the agent does not cover what somebody else submits.
    const valid = await delegation(person, agent);
    await submit(shop, agent, person, valid);

    // The receipts are stored. Only the last one has a delegation that covers it.
    const covered = await submit(agent, shop, person, valid);
    await vi.waitFor(async () => expect((await signals(person)).map((signal) => signal.receipt_id)).toContain(covered));
    expect(await signals(person)).toHaveLength(1);
    expect(await sql('SELECT count(*)::int AS stored FROM receipts WHERE entity_id = ANY($1)', [[agent.id, shop.id]])).toEqual([{ stored: 7 }]);
  });
});
