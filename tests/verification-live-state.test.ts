// SPDX-License-Identifier: Apache-2.0
//
// Verification answers for the state a commit or handshake is in now.
//
// Each case verifies, changes the state, then sends the same request again in
// the same process. Nothing here clears protocolWrite's idempotency cache:
// doing so between the two calls would hide a verdict served from memory. The
// routes, protocolWrite and the commit and handshake code are the real ones;
// only the database, the caller's identity and the policy score are stand-ins.
// Every test is its own caller, so no test can be answered from another's.

import { randomUUID } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const h = vi.hoisted(() => ({ client: null as any, caller: null as any }));

vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => h.client,
  authenticateRequest: vi.fn(async () => ({ entity: { ...h.caller }, permissions: ['write'] })),
}));

vi.mock('@/lib/canonical-evaluator', () => ({
  canonicalEvaluate: vi.fn(async () => ({
    score: 80,
    confidence: 'confident',
    profile: {},
    policyResult: { pass: true, failures: [], warnings: [] },
  })),
}));

vi.mock('@/lib/logger.js', () => ({
  logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

import { POST as issueRoute } from '@/app/api/commit/issue/route';
import { POST as verifyRoute } from '@/app/api/commit/verify/route';
import { POST as revokeRoute } from '@/app/api/commit/[commitId]/revoke/route';
import { POST as receiptRoute } from '@/app/api/commit/[commitId]/receipt/route';
import { POST as verifyHandshakeRoute } from '@/app/api/handshake/[handshakeId]/verify/route';
import { POST as revokeHandshakeRoute } from '@/app/api/handshake/[handshakeId]/revoke/route';
import { canonicalEvaluate } from '@/lib/canonical-evaluator';
import { issueCommit } from '@/lib/commit';
import {
  buildGateCommitBindingFromIssueRequest,
  GATE_COMMIT_BINDING_VERSION,
  hashGateCommitBinding,
} from '@/lib/gate-commit-binding';
import { protocolWrite, COMMAND_TYPES, _internals } from '@/lib/protocol-write';

type Row = Record<string, any>;

const MINUTE = 60_000;

/**
 * Tables that keep what is written to them, so a later read sees the change.
 * protocol_events.idempotency_key is unique, as in migration 032: an insert that
 * repeats a key is refused, and an upsert can ignore it.
 */
function createDatabase() {
  const tables: Record<string, Row[]> = {};
  const rpcs: Record<string, (args: Row) => { data?: any; error?: any }> = {};
  const db = {
    offline: false,
    rows: (name: string): Row[] => (tables[name] ??= []),
    onRpc(name: string, handler: (args: Row) => { data?: any; error?: any }) {
      rpcs[name] = vi.fn(handler);
      return rpcs[name];
    },
    client: {
      from(name: string) {
        const filters: Array<(row: Row) => boolean> = [];
        let changes: Row | null = null;
        let inserted: Row | null = null;
        let ignoreDuplicates = false;
        let max = Infinity;
        const run = () => {
          if (db.offline) return { data: null, error: { message: 'connection refused' } };
          if (inserted) {
            const key = name === 'protocol_events' ? inserted.idempotency_key : null;
            if (key && db.rows(name).some((row) => row.idempotency_key === key)) {
              return ignoreDuplicates ? { data: [], error: null } : {
                data: null,
                error: { code: '23505', message: 'duplicate key value violates unique constraint "protocol_events_idempotency_key_key"' },
              };
            }
            db.rows(name).push(structuredClone(inserted));
            return { data: [inserted], error: null };
          }
          const matched = db.rows(name).filter((row) => filters.every((keep) => keep(row))).slice(0, max);
          if (changes) for (const row of matched) Object.assign(row, changes);
          return { data: matched.map((row) => structuredClone(row)), error: null };
        };
        const one = async () => {
          const { data, error } = run();
          return { data: data?.[0] ?? null, error };
        };
        const where = (keep: (row: Row) => boolean) => { filters.push(keep); return query; };
        const query: any = {
          select: () => query,
          insert: (row: Row) => { inserted = row; return query; },
          upsert: (row: Row, options: Row) => { ignoreDuplicates = options.ignoreDuplicates; inserted = row; return query; },
          update: (values: Row) => { changes = values; return query; },
          eq: (column: string, value: unknown) => where((row) => row[column] === value),
          neq: (column: string, value: unknown) => where((row) => row[column] !== value),
          in: (column: string, values: unknown[]) => where((row) => values.includes(row[column])),
          is: (column: string, value: unknown) => where((row) => (row[column] ?? null) === value),
          contains: (column: string, part: Row) => where((row) => Object.entries(part).every(([key, value]) => row[column]?.[key] === value)),
          limit: (n: number) => { max = n; return query; },
          single: one,
          maybeSingle: one,
          then: (resolve: any, reject: any) => Promise.resolve(run()).then(resolve, reject),
        };
        return query;
      },
      rpc: async (name: string, args: Row) => {
        if (!rpcs[name]) throw new Error(`unexpected rpc: ${name}`);
        return { data: null, error: null, ...rpcs[name](args) };
      },
    },
  };
  return db;
}

let db: ReturnType<typeof createDatabase>;
let callerId: string;

beforeEach(() => {
  db = createDatabase();
  h.client = db.client;
  callerId = `entity-${randomUUID()}`;
  h.caller = { id: randomUUID(), entity_id: callerId };
});

afterEach(() => {
  vi.useRealTimers();
});

function post(body: unknown) {
  return new Request('https://ep.example/api', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer ep_live_test' },
    body: JSON.stringify(body),
  }) as any;
}

const eventsOf = (type: string) => db.rows('protocol_events').filter((event) => event.command_type === type);

// ── Commits ─────────────────────────────────────────────────────────────────

const commitParams = (commitId: string) => ({ params: Promise.resolve({ commitId }) });

async function issue(): Promise<string> {
  const response = await issueRoute(post({ action_type: 'install', entity_id: callerId }));
  expect(response.status).toBe(201);
  return (await response.json()).commit.commit_id;
}

async function verify(commitId: unknown) {
  const response = await verifyRoute(post({ commit_id: commitId }));
  return { http: response.status, ...(await response.json()) };
}

describe('POST /api/commit/verify reads current state', () => {
  it('refuses a commit revoked after it was verified', async () => {
    const commitId = await issue();
    expect(await verify(commitId)).toMatchObject({ valid: true, status: 'active', reasons: [] });

    const revoked = await revokeRoute(post({ reason: 'principal withdrew approval' }), commitParams(commitId));
    expect(revoked.status).toBe(200);

    expect(await verify(commitId)).toMatchObject({
      http: 200, valid: false, status: 'revoked', reasons: ['revoked'],
    });
  });

  it('refuses a commit fulfilled after it was verified', async () => {
    const commitId = await issue();
    expect(await verify(commitId)).toMatchObject({ valid: true, status: 'active' });

    db.rows('entities').push({ id: h.caller.id, entity_id: callerId });
    db.rows('receipts').push({ receipt_id: 'ep_rcpt_1', entity_id: h.caller.id });
    const fulfilled = await receiptRoute(post({ receipt_id: 'ep_rcpt_1' }), commitParams(commitId));
    expect(fulfilled.status).toBe(200);

    expect(await verify(commitId)).toMatchObject({
      http: 200, valid: false, status: 'fulfilled', reasons: ['fulfilled'],
    });
  });

  it('refuses a commit that expired after it was verified', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const issuedAt = Date.parse('2026-01-01T00:00:00.000Z');
    vi.setSystemTime(issuedAt);
    const commitId = await issue();

    // The default lifetime is ten minutes. The two checks are six minutes
    // apart, on either side of the deadline.
    vi.setSystemTime(issuedAt + 5 * MINUTE);
    expect(await verify(commitId)).toMatchObject({ valid: true, status: 'active' });

    vi.setSystemTime(issuedAt + 11 * MINUTE);
    expect(await verify(commitId)).toMatchObject({
      http: 200, valid: false, status: 'expired', reasons: ['expired'],
    });
  });

  it('refuses a commit whose signing key was revoked after it was verified', async () => {
    const commitId = await issue();
    expect(await verify(commitId)).toMatchObject({ valid: true, status: 'active' });

    const [{ kid }] = db.rows('commits');
    db.rows('revoked_commit_keys').push({ kid, revoked_by: 'operator-1' });

    expect(await verify(commitId)).toMatchObject({ http: 200, valid: false, reasons: ['kid_revoked'] });
  });

  it('reports an error, not the earlier verdict, when current state cannot be read', async () => {
    const commitId = await issue();
    expect(await verify(commitId)).toMatchObject({ valid: true });

    db.offline = true;

    const outage = await verify(commitId);
    expect(outage.http).toBe(500);
    expect(outage.valid).toBeUndefined();
  });

  it.each<[string, (id: string) => unknown]>([
    ['a list', (id) => [id]],
    ['an object', (id) => ({ id })],
    ['a number', () => 1],
    ['an id with something behind it', (id) => `${id}\n`],
    ['an id in capital letters', (id) => id.toUpperCase()],
    ['a very long text', (id) => id + '0'.repeat(20_000)],
  ])('refuses %s without asking the database', async (_what, form) => {
    const commitId = await issue();
    db.offline = true;

    expect(await verify(form(commitId))).toMatchObject({ http: 400, type: expect.stringContaining('invalid_commit_id') });
    expect(eventsOf('verify_commit')).toEqual([]);
  });

  it('logs one event for each answer, however often it is asked for', async () => {
    const commitId = await issue();
    await verify(commitId);
    await verify(commitId);
    await revokeRoute(post({ reason: 'principal withdrew approval' }), commitParams(commitId));
    await verify(commitId);
    await verify(commitId);

    const events = eventsOf('verify_commit');
    expect(events.map((event) => event.payload_json.status)).toEqual(['active', 'revoked']);
    for (const event of events) {
      expect(event).toMatchObject({
        aggregate_type: 'commit',
        aggregate_id: commitId,
        actor_authority_id: 'public',
        payload_json: { commit_id: commitId },
      });
    }
  });
});

describe('POST /api/commit/issue', () => {
  it('issues and records a commit for an amount with cents', async () => {
    const issued = await issueRoute(post({ action_type: 'install', entity_id: callerId, max_value_usd: 19.99 }));
    expect(issued.status).toBe(201);
    const { commit } = await issued.json();

    expect(eventsOf('issue_commit')).toMatchObject([{ aggregate_id: commit.commit_id, payload_json: { max_value_usd: 19.99 } }]);
    expect(await verify(commit.commit_id)).toMatchObject({ valid: true, status: 'active' });
  });

  it('evaluates an identical request again', async () => {
    const request = { action_type: 'install', entity_id: callerId };
    const first = await (await issueRoute(post(request))).json();
    vi.mocked(canonicalEvaluate).mockResolvedValueOnce({
      score: 5, policyResult: { pass: false, failures: ['min_score'], warnings: [] },
    } as any);
    const second = await (await issueRoute(post(request))).json();

    expect([first.decision, second.decision]).toEqual(['allow', 'deny']);
    expect(second.commit.commit_id).not.toBe(first.commit.commit_id);
  });
});

describe('POST /api/commit/issue verifies its gate_ref against current state', () => {
  it('refuses a gate_ref revoked after it was verified, before trying to consume it', async () => {
    const request = { action_type: 'transact', entity_id: callerId };
    const gate = await issueCommit({
      ...request,
      scope: {
        gate_binding_version: GATE_COMMIT_BINDING_VERSION,
        gate_binding_hash: hashGateCommitBinding(buildGateCommitBindingFromIssueRequest(request)),
      },
    });
    // The gate verifies, but the first attempt fails before using it up.
    const consume = db.onRpc('consume_gate_ref_atomic', () => ({ error: { code: '57P01', message: 'terminating' } }));
    const first = await issueRoute(post({ ...request, gate_ref: gate.commit_id }));
    expect(first.status).toBe(503);
    expect(consume).toHaveBeenCalledTimes(1);

    const revoked = await revokeRoute(post({ reason: 'policy change' }), commitParams(gate.commit_id));
    expect(revoked.status).toBe(200);

    const second = await issueRoute(post({ ...request, gate_ref: gate.commit_id }));
    expect(second.status).toBe(403);
    expect(await second.json()).toMatchObject({ detail: 'gate_ref is not an active, verified allow commit' });
    expect(consume).toHaveBeenCalledTimes(1);
  });
});

// ── Handshakes ──────────────────────────────────────────────────────────────

const NONCE = 'binding-nonce';
let handshakeId: string;

/** A handshake that verifies as accepted, with the RPCs that finalize it. */
function seedHandshake() {
  handshakeId = randomUUID();
  const handshake: Row = { handshake_id: handshakeId, mode: 'mutual', status: 'initiated' };
  const binding: Row = {
    handshake_id: handshakeId,
    binding_hash: 'binding-hash',
    nonce: NONCE,
    expires_at: new Date(Date.now() + 10 * MINUTE).toISOString(),
    consumed_at: null,
  };
  const parties = [{ id: 'party-1', handshake_id: handshakeId, party_role: 'initiator', entity_ref: callerId }];
  db.rows('handshakes').push(handshake);
  db.rows('handshake_bindings').push(binding);
  db.rows('handshake_parties').push(...parties);

  db.onRpc('load_verify_context', () => ({
    data: structuredClone({
      handshake,
      binding,
      parties,
      presentations: [{ party_role: 'initiator', verified: true, revocation_status: 'good' }],
    }),
  }));
  db.onRpc('verify_handshake_writes', (args) => {
    handshake.status = args.p_new_status;
    if (args.p_consume_binding) binding.consumed_at = new Date().toISOString();
    return { data: { ok: true } };
  });
  db.onRpc('revoke_handshake_atomic', () => {
    handshake.status = 'revoked';
    return { data: { status: 'revoked' } };
  });
}

const handshakeParams = () => ({ params: Promise.resolve({ handshakeId }) });

async function verifyHandshake(body: Row = { nonce: NONCE }) {
  const response = await verifyHandshakeRoute(post(body), handshakeParams());
  return { http: response.status, ...(await response.json()) };
}

describe('POST /api/handshake/{id}/verify reads current state', () => {
  beforeEach(seedHandshake);

  it('does not accept a handshake again after it was revoked', async () => {
    expect(await verifyHandshake()).toMatchObject({ http: 200, outcome: 'accepted' });

    const revoked = await revokeHandshakeRoute(post({ reason: 'counterparty compromised' }), handshakeParams());
    expect(revoked.status).toBe(200);

    expect(await verifyHandshake()).toMatchObject({
      http: 200, outcome: 'rejected', reason_codes: ['binding_already_consumed'],
    });
  });

  it('accepts one binding once', async () => {
    expect(await verifyHandshake()).toMatchObject({ outcome: 'accepted' });
    expect(await verifyHandshake()).toMatchObject({
      outcome: 'rejected', reason_codes: ['binding_already_consumed'],
    });
  });

  it('logs only the answer when another check was a moment faster', async () => {
    db.onRpc('verify_handshake_writes', () => ({ data: { ok: false, already_consumed: true, consumed_at: new Date().toISOString() } }));
    const sent = { nonce: NONCE, payload: { iban: 'DE89370400440532013000' } };
    const answer = { outcome: 'rejected', reason_codes: ['binding_already_consumed'] };

    expect(await verifyHandshake(sent)).toMatchObject({ http: 200, ...answer });

    expect(eventsOf('verify_handshake').map((event) => event.payload_json)).toEqual([{ handshake_id: handshakeId, ...answer }]);
  });

  it('answers a repeat check of a rejected handshake with a state conflict', async () => {
    expect(await verifyHandshake({})).toMatchObject({ http: 200, outcome: 'rejected', reason_codes: ['nonce_required'] });
    expect(await verifyHandshake({})).toMatchObject({ http: 409, error: { code: 'EP-3003' } });
  });
});

// ── The other commands ──────────────────────────────────────────────────────

it('refuses a write that could not be recorded before anything changes', async () => {
  const consume = db.onRpc('consume_handshake_atomic', () => ({ data: [{ id: 'consumption-1' }] }));

  await expect(protocolWrite({
    type: COMMAND_TYPES.CONSUME_HANDSHAKE_BINDING,
    actor: callerId,
    // Past 2^53 a number no longer says exactly which one was meant.
    input: { handshake_id: 'handshake-1', binding_hash: 'binding-hash', consumed_by_type: 'payment', consumed_by_id: 2 ** 53 },
  })).rejects.toMatchObject({ code: 'VALIDATION_ERROR', status: 400 });

  expect(consume).not.toHaveBeenCalled();
});

describe('one-time consumption refuses an exact replay', () => {
  it('consume_handshake_binding', async () => {
    let consumed = false;
    db.onRpc('consume_handshake_atomic', () => {
      if (consumed) return { error: { code: '23505', message: 'duplicate key value violates unique constraint' } };
      consumed = true;
      return { data: [{ id: 'consumption-1' }] };
    });
    const command = {
      type: COMMAND_TYPES.CONSUME_HANDSHAKE_BINDING,
      actor: callerId,
      input: {
        handshake_id: 'handshake-1', binding_hash: 'binding-hash', consumed_by_type: 'trust_gate', consumed_by_id: 'gate-1',
      },
    };

    expect(await protocolWrite(command)).toMatchObject({ consumed: true });
    await expect(protocolWrite(command)).rejects.toMatchObject({ code: 'ALREADY_CONSUMED', status: 409 });
  });

  it('signoff_consume', async () => {
    const attestation: Row = {
      signoff_id: 'signoff-1',
      handshake_id: 'handshake-1',
      challenge_id: 'challenge-1',
      binding_hash: 'binding-hash',
      human_entity_ref: callerId,
      status: 'approved',
      expires_at: new Date(Date.now() + 10 * MINUTE).toISOString(),
    };
    db.rows('signoff_attestations').push(attestation);
    db.onRpc('consume_signoff_atomic', () => {
      attestation.status = 'consumed';
      return { data: { signoff_consumption_id: 'signoff-consumption-1' } };
    });
    const command = {
      type: COMMAND_TYPES.SIGNOFF_CONSUME,
      actor: callerId,
      input: { signoffId: 'signoff-1', executionRef: 'execution-1' },
    };

    await expect(protocolWrite(command)).resolves.toBeDefined();
    await expect(protocolWrite(command)).rejects.toMatchObject({ code: 'INVALID_ATTESTATION_STATE', status: 409 });
  });
});

it('logs that someone viewed a signoff challenge once an hour', async () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  const view = { type: COMMAND_TYPES.SIGNOFF_CHALLENGE_VIEW, actor: callerId, input: { challenge_id: 'challenge-1' } };
  vi.setSystemTime(Date.parse('2026-01-01T09:58:00.000Z'));
  await protocolWrite(view);
  await protocolWrite(view);
  expect(eventsOf('signoff_challenge_view')).toHaveLength(1);

  vi.setSystemTime(Date.parse('2026-01-01T10:01:00.000Z'));
  await protocolWrite(view);
  expect(eventsOf('signoff_challenge_view')).toHaveLength(2);
});

// A replay reports what a command did, which is only right where the answer
// cannot go stale. A command left off the list answers live, so adding one
// here is a decision that this test makes visible.
it('replays confirmations and one-way transitions only', () => {
  const replayed = [..._internals.IDEMPOTENT_COMMANDS].sort();
  const live = Object.values(COMMAND_TYPES).filter((type) => !_internals.IDEMPOTENT_COMMANDS.has(type)).sort();

  expect(live).toEqual([
    'add_presentation',
    'consume_handshake_binding',
    'file_dispute',
    'initiate_handshake',
    'issue_commit',
    'signoff_attest',
    'signoff_challenge_issue',
    'signoff_challenge_view',
    'signoff_consume',
    'submit_auto_receipt',
    'submit_receipt',
    'verify_commit',
    'verify_handshake',
  ]);
  expect(replayed).toEqual([
    'appeal_dispute',
    'confirm_receipt',
    'escalate_disputes',
    'expire_continuity_claims',
    'expire_receipts',
    'eye_create_suppression',
    'eye_issue_advisory',
    'eye_record_observation',
    'eye_revoke_suppression',
    'file_report',
    'resolve_appeal',
    'resolve_dispute',
    'respond_dispute',
    'revoke_commit',
    'revoke_handshake',
    'signoff_attestation_expire',
    'signoff_attestation_revoke',
    'signoff_challenge_expire',
    'signoff_challenge_revoke',
    'signoff_deny',
    'withdraw_dispute',
  ]);
});
