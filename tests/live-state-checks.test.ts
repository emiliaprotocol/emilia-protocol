// SPDX-License-Identifier: Apache-2.0
/**
 * Checks report the state at the time of the call, and an identical request for
 * a commit is evaluated again on every server.
 *
 * Runs the real protocolWrite() pipeline with the real commit and handshake
 * code over an in-memory database. The database enforces the rule that matters
 * here: protocol_events.idempotency_key is UNIQUE (032_protocol_events.sql).
 *
 * The idempotency cache is never cleared between a check and its repeat. A new
 * commit, handshake or request per test keeps the tests apart. onAnotherServer()
 * empties the cache, because every server process has its own.
 */

import crypto from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

type Row = Record<string, any>;

// ── In-memory database ──────────────────────────────────────────────────────

const db = vi.hoisted(() => ({ tables: {} as Record<string, any[]>, eventLogDown: false }));
const trust = vi.hoisted(() => ({ lost: false }));

function table(name: string): Row[] {
  db.tables[name] ??= [];
  return db.tables[name];
}

function insertRow(name: string, row: Row) {
  if (name === 'protocol_events') {
    if (db.eventLogDown) return { data: null, error: { code: '08006', message: 'connection failure' } };
    const key = row.idempotency_key;
    if (key != null && table(name).some((existing) => existing.idempotency_key === key)) {
      return {
        data: null,
        error: {
          code: '23505',
          message: 'duplicate key value violates unique constraint "protocol_events_idempotency_key_key"',
        },
      };
    }
  }
  table(name).push({ ...row });
  return { data: null, error: null };
}

function query(name: string) {
  const filters: Array<(row: Row) => boolean> = [];
  let patch: Row | null = null;
  const matching = () => table(name).filter((row) => filters.every((matches) => matches(row)));
  const run = () => {
    const rows = matching();
    if (patch) rows.forEach((row) => Object.assign(row, patch));
    return rows;
  };
  const chain: any = {
    select: () => chain,
    limit: () => chain,
    order: () => chain,
    update: (values: Row) => { patch = values; return chain; },
    insert: async (row: Row) => insertRow(name, row),
    upsert: async (row: Row, { ignoreDuplicates }: Row) => {
      const inserted = insertRow(name, row);
      return ignoreDuplicates && inserted.error?.code === '23505' ? { data: null, error: null } : inserted;
    },
    eq: (column: string, value: unknown) => { filters.push((row) => row[column] === value); return chain; },
    neq: (column: string, value: unknown) => { filters.push((row) => row[column] !== value); return chain; },
    gte: () => chain,
    maybeSingle: async () => ({ data: run()[0] ?? null, error: null }),
    single: async () => ({ data: run()[0] ?? null, error: null }),
    then: (resolve: any, reject: any) => Promise.resolve({ data: run(), error: null }).then(resolve, reject),
  };
  return chain;
}

// The two database functions a handshake check calls, reduced to their effect.
async function rpc(name: string, args: Row) {
  const of = (rows: Row[]) => rows.filter((row) => row.handshake_id === args.p_handshake_id);
  const [handshake] = of(table('handshakes'));
  const [binding] = of(table('handshake_bindings'));
  if (name === 'load_verify_context') {
    return {
      data: {
        handshake,
        binding,
        parties: of(table('handshake_parties')),
        presentations: of(table('handshake_presentations')),
      },
      error: null,
    };
  }
  if (name === 'verify_handshake_writes') {
    handshake.status = args.p_new_status;
    if (args.p_consume_binding) binding.consumed_at = new Date().toISOString();
    return { data: { ok: true }, error: null };
  }
  throw new Error(`unexpected rpc ${name}`);
}

vi.mock('../lib/supabase.js', () => ({
  getServiceClient: () => ({ from: query, rpc }),
}));

vi.mock('../lib/canonical-evaluator.js', () => ({
  canonicalEvaluate: async () => (trust.lost
    ? { score: 5, policyResult: { pass: false, failures: ['min_score'], warnings: [] } }
    : { score: 90, policyResult: { pass: true, failures: [], warnings: [] } }),
}));

import { fulfillCommit, _internals as commitInternals } from '../lib/commit.js';
import { verifyHandshake } from '../lib/handshake/verify.js';
import { protocolWrite, COMMAND_TYPES, _internals } from '../lib/protocol-write.js';
import { POST as verifyRoute } from '../app/api/commit/verify/route.js';

const MINUTE = 60_000;
const START = new Date('2026-06-01T12:00:00.000Z');

/** Store an active commit with a real signature, valid for five minutes. */
function storeCommit(): string {
  const commit_id = `epc_${crypto.randomUUID().replaceAll('-', '')}`;
  const signed = {
    commit_id,
    entity_id: 'agent-1',
    kid: 'ep-signing-key-1',
    principal_id: null,
    counterparty_entity_id: null,
    delegation_id: null,
    action_type: 'install',
    decision: 'allow',
    scope: null,
    max_value_usd: null,
    context: null,
    nonce: crypto.randomUUID(),
    expires_at: new Date(Date.now() + 5 * MINUTE).toISOString(),
    created_at: new Date().toISOString(),
  };
  const { signature } = commitInternals.signPayload(commitInternals.buildCanonicalPayload(signed));
  table('commits').push({ ...signed, signature, status: 'active' });
  return commit_id;
}

const checkCommit = (commit_id: string) => protocolWrite({
  type: COMMAND_TYPES.VERIFY_COMMIT,
  actor: 'public',
  input: { commit_id },
});

const eventsFor = (id: string) => table('protocol_events').filter((event) => event.aggregate_id === id);

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'], now: START });
  db.tables = {};
  db.eventLogDown = false;
  trust.lost = false;
});

afterEach(() => {
  vi.useRealTimers();
});

// ── Commits ─────────────────────────────────────────────────────────────────

describe('a commit check reports the current state', () => {
  it.each([
    ['revoked', 'revoked', (commit_id: string) => protocolWrite({
      type: COMMAND_TYPES.REVOKE_COMMIT,
      actor: 'agent-1',
      input: { commit_id, reason: 'no longer needed' },
    })],
    ['fulfilled', 'fulfilled', (commit_id: string) => fulfillCommit(commit_id)],
    ['past its expiry', 'expired', async () => { vi.setSystemTime(START.getTime() + 6 * MINUTE); }],
    ['signed with a revoked key', 'kid_revoked', async () => {
      table('revoked_commit_keys').push({ kid: 'ep-signing-key-1' });
    }],
  ])('refuses a commit that is %s', async (_label, reason, change) => {
    const commit_id = storeCommit();
    expect(await checkCommit(commit_id)).toMatchObject({ valid: true, status: 'active', reasons: [] });

    await change(commit_id);

    expect(await checkCommit(commit_id)).toMatchObject({ valid: false, reasons: [reason] });
  });

  it('gives the same answer through POST /api/commit/verify', async () => {
    const commit_id = storeCommit();
    const post = async () => (await verifyRoute(new Request('https://ep.test/api/commit/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ commit_id }),
    }) as any)).json();
    expect(await post()).toMatchObject({ valid: true, status: 'active' });

    await protocolWrite({
      type: COMMAND_TYPES.REVOKE_COMMIT,
      actor: 'agent-1',
      input: { commit_id, reason: 'no longer needed' },
    });

    expect(await post()).toMatchObject({ valid: false, status: 'revoked', reasons: ['revoked'] });
  });

  it('answers every check, and records the same answer once an hour', async () => {
    const commit_id = storeCommit();
    const answer = { commit_id, valid: true, status: 'active', reasons: [] };

    for (let i = 0; i < 3; i += 1) {
      expect(await checkCommit(commit_id)).toMatchObject({ valid: true });
    }
    expect(eventsFor(commit_id).map((event) => event.payload_json)).toEqual([answer]);

    // The same answer to someone else is an event of its own.
    await protocolWrite({ type: COMMAND_TYPES.VERIFY_COMMIT, actor: 'agent-2', input: { commit_id } });
    expect(eventsFor(commit_id).map((event) => event.actor_authority_id)).toEqual(['public', 'agent-2']);

    vi.setSystemTime(START.getTime() + 6 * MINUTE);
    await checkCommit(commit_id);
    await checkCommit(commit_id);
    vi.setSystemTime(START.getTime() + 60 * MINUTE);
    await checkCommit(commit_id);
    const expired = { commit_id, valid: false, status: 'expired', reasons: ['expired'] };
    expect(eventsFor(commit_id).map((event) => event.payload_json)).toEqual([answer, answer, expired, expired]);
  });

  it('gives no answer when the check cannot be recorded', async () => {
    const commit_id = storeCommit();
    await checkCommit(commit_id);
    db.eventLogDown = true;

    await expect(checkCommit(commit_id)).rejects.toMatchObject({ code: 'EVENT_PERSISTENCE_FAILED' });
  });

  it('records nothing for a commit that does not exist', async () => {
    expect(await checkCommit('epc_unknown')).toMatchObject({ valid: false, status: 'not_found' });
    expect(await checkCommit('epc_unknown')).toMatchObject({ valid: false, status: 'not_found' });
    expect(eventsFor('epc_unknown')).toHaveLength(0);
  });
});

// ── Handshakes ──────────────────────────────────────────────────────────────

describe('a handshake check reports the current state', () => {
  function storeHandshake(): string {
    const handshake_id = `eph_${crypto.randomUUID()}`;
    table('handshakes').push({ handshake_id, mode: 'mutual', status: 'pending_verification' });
    table('handshake_bindings').push({
      handshake_id,
      nonce: 'nonce-1',
      payload_hash: null,
      binding_hash: 'binding-1',
      expires_at: new Date(Date.now() + 10 * MINUTE).toISOString(),
      consumed_at: null,
    });
    for (const party_role of ['initiator', 'responder']) {
      table('handshake_parties').push({ handshake_id, id: `${handshake_id}-${party_role}`, party_role });
      table('handshake_presentations').push({ handshake_id, party_role, verified: true });
    }
    return handshake_id;
  }

  const checkHandshake = (handshake_id: string) => verifyHandshake(handshake_id, {
    actor: 'agent-1',
    nonce: 'nonce-1',
  });

  it('accepts a handshake once and refuses every repeat', async () => {
    const handshake_id = storeHandshake();
    expect(await checkHandshake(handshake_id)).toMatchObject({ outcome: 'accepted', reason_codes: [] });

    for (let i = 0; i < 2; i += 1) {
      expect(await checkHandshake(handshake_id)).toMatchObject({
        outcome: 'rejected',
        reason_codes: ['binding_already_consumed'],
      });
    }
    // The acceptance is recorded by the database function, the refusal here.
    expect(eventsFor(handshake_id)).toHaveLength(1);
  });

  it('does not accept a handshake that was revoked after it was accepted', async () => {
    const handshake_id = storeHandshake();
    await checkHandshake(handshake_id);
    table('handshakes').find((row) => row.handshake_id === handshake_id)!.status = 'revoked';

    expect((await checkHandshake(handshake_id)).outcome).toBe('rejected');
  });
});

// ── Identical requests ──────────────────────────────────────────────────────

describe('an identical request', () => {
  const onAnotherServer = () => _internals._idempotencyCache.clear();

  /** A request for a five-minute commit that can be repeated exactly, and that no other test sends. */
  function commitRequest() {
    const input = {
      entity_id: 'agent-1',
      action_type: 'install',
      scope: { request: crypto.randomUUID() },
      expiry_ms: 5 * MINUTE,
    };
    return () => protocolWrite({ type: COMMAND_TYPES.ISSUE_COMMIT, actor: 'agent-1', input });
  }

  /** The issue of every stored commit is recorded exactly once. */
  const expectEveryIssueRecorded = () => {
    const recorded = table('protocol_events')
      .filter((event) => event.command_type === 'issue_commit')
      .map((event) => event.aggregate_id);
    expect(recorded.sort()).toEqual(table('commits').map((commit) => commit.commit_id).sort());
  };

  it('is evaluated again, and gets its own commit while the first is still good', async () => {
    const request = commitRequest();
    const first = await request();
    const second = await request();
    trust.lost = true;
    const third = await request();

    expect([first, second, third].map((commit) => commit.decision)).toEqual(['allow', 'allow', 'deny']);
    expect(new Set([first, second, third].map((commit) => commit.commit_id)).size).toBe(3);
    expectEveryIssueRecorded();
  });

  it.each([
    ['revoked', (commit_id: string) => protocolWrite({
      type: COMMAND_TYPES.REVOKE_COMMIT,
      actor: 'agent-1',
      input: { commit_id, reason: 'no longer needed' },
    })],
    ['fulfilled', (commit_id: string) => fulfillCommit(commit_id)],
    ['past its expiry', async () => { vi.setSystemTime(START.getTime() + 6 * MINUTE); }],
  ])('issues a new commit when the first one is %s', async (_label, change) => {
    const request = commitRequest();
    const first = await request();
    await change(first.commit_id);

    const second = await request();

    expect(second.commit_id).not.toBe(first.commit_id);
    expect(await checkCommit(second.commit_id)).toMatchObject({ valid: true, reasons: [] });
    expectEveryIssueRecorded();
  });

  it('gets its own commit and event on another server', async () => {
    const request = commitRequest();
    const first = await request();
    onAnotherServer();

    expect((await request()).commit_id).not.toBe(first.commit_id);
    expect(table('commits')).toHaveLength(2);
    expectEveryIssueRecorded();
  });

  it('gets its own commit and event when several arrive at once', async () => {
    const request = commitRequest();

    const commits = await Promise.all(Array.from({ length: 5 }, request));

    expect(new Set(commits.map((commit) => commit.commit_id)).size).toBe(5);
    expectEveryIssueRecorded();
  });

  it('stores no commit when its event cannot be recorded', async () => {
    db.eventLogDown = true;

    await expect(commitRequest()()).rejects.toMatchObject({ code: 'EVENT_PERSISTENCE_FAILED' });
    expect(table('commits')).toHaveLength(0);
  });

  it('is recorded on another server for other writes too', async () => {
    table('entities').push({ id: 'uuid-1', entity_id: 'agent-1' });
    const report = () => protocolWrite({
      type: COMMAND_TYPES.FILE_REPORT,
      actor: 'anonymous',
      input: { entity_id: 'agent-1', report_type: 'other', description: 'the same report' },
    });
    const first = await report();
    onAnotherServer();
    const second = await report();

    expect(eventsFor(first.report_id)).toHaveLength(1);
    expect(eventsFor(second.report_id)).toHaveLength(1);
  });
});

// ── Which commands may be answered from the cache ───────────────────────────

describe('the idempotency cache', () => {
  it('still answers an identical retry of a write without running it twice', async () => {
    const commit_id = storeCommit();
    const revoke = {
      type: COMMAND_TYPES.REVOKE_COMMIT,
      actor: 'agent-1',
      input: { commit_id, reason: 'no longer needed' },
    };
    const first = await protocolWrite(revoke);
    expect(first._idempotent).toBeUndefined();

    expect(await protocolWrite(revoke)).toEqual({ ...first, _idempotent: true });
    expect(eventsFor(commit_id)).toHaveLength(1);
  });

  it('leaves out every command whose answer depends on the current state', () => {
    // A new command is not cached until someone adds it to the list. When this
    // fails for one, decide first: can its right answer change while its input
    // stays the same? Then it belongs here, not in the cache.
    const notCached = Object.values(COMMAND_TYPES).filter((type) => !_internals.IDEMPOTENT_COMMANDS.has(type));

    expect(notCached.sort()).toEqual([
      COMMAND_TYPES.ADD_PRESENTATION,
      COMMAND_TYPES.CONSUME_HANDSHAKE_BINDING,
      COMMAND_TYPES.FILE_DISPUTE,
      COMMAND_TYPES.INITIATE_HANDSHAKE,
      COMMAND_TYPES.ISSUE_COMMIT,
      COMMAND_TYPES.SIGNOFF_ATTEST,
      COMMAND_TYPES.SIGNOFF_CHALLENGE_ISSUE,
      COMMAND_TYPES.SIGNOFF_CHALLENGE_VIEW,
      COMMAND_TYPES.SIGNOFF_CONSUME,
      COMMAND_TYPES.SUBMIT_AUTO_RECEIPT,
      COMMAND_TYPES.SUBMIT_RECEIPT,
      COMMAND_TYPES.VERIFY_COMMIT,
      COMMAND_TYPES.VERIFY_HANDSHAKE,
    ].sort());
  });
});
