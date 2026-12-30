import { readFileSync } from 'node:fs';
import { describe, it, expect, vi, beforeEach } from 'vitest';

// ============================================================================
// Route-contract tests for EP Commit routes
//
// These verify that each commit route returns the exact JSON shape that
// the MCP server and SDKs expect. We mock the underlying lib functions
// and auth layer so these are pure contract tests.
// ============================================================================

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

const routeDbState = vi.hoisted(() => ({
  gateCommit: null,
  gateReadError: null,
  consumeData: [{ gate_ref: 'epc_gate_allow' }],
  consumeError: null,
  revokedKeys: () => ({ data: [], error: null }),
}));

// Mock getServiceClient for gate_ref verification and atomic consumption, and
// for the revoked labels that the key list looks up.
vi.mock('@/lib/supabase', () => {
  const client = {
    from: vi.fn(() => ({
      select: vi.fn().mockReturnThis(),
      eq: vi.fn().mockReturnThis(),
      maybeSingle: vi.fn(async () => ({
        data: routeDbState.gateCommit,
        error: routeDbState.gateReadError,
      })),
      insert: vi.fn().mockResolvedValue({ error: null }),
      in: vi.fn(async () => routeDbState.revokedKeys()),
      upsert: vi.fn().mockResolvedValue({ error: null }),
    })),
    rpc: vi.fn(async () => ({
      data: routeDbState.consumeData,
      error: routeDbState.consumeError,
    })),
  };
  return {
    authenticateRequest: vi.fn(),
    getServiceClient: vi.fn().mockReturnValue(client),
    __mockServiceClient: client,
  };
});

vi.mock('@/lib/commit', async (importOriginal) => ({
  isCommitId: ((await importOriginal()) as any).isCommitId,
  issueCommit: vi.fn(),
  verifyCommit: vi.fn(),
  getCommitStatus: vi.fn(),
  revokeCommit: vi.fn(),
  bindReceiptToCommit: vi.fn(),
  fulfillCommit: vi.fn(),
  _internals: {
    getPublicKeyBase64: vi.fn(),
    getAllTrustedKeys: vi.fn(),
  },
  CommitError: class CommitError extends Error {
    constructor(message, status, code) {
      super(message);
      this.status = status;
      this.code = code;
    }
  },
}));

vi.mock('@/lib/commit-auth', () => ({
  authorizeCommitIssuance: vi.fn(),
  authorizeCommitAccess: vi.fn(),
}));

import { authenticateRequest, __mockServiceClient as mockServiceClient } from '@/lib/supabase';
import {
  issueCommit,
  verifyCommit,
  getCommitStatus,
  revokeCommit,
  bindReceiptToCommit,
  fulfillCommit,
  CommitError,
  _internals as commitInternals,
} from '@/lib/commit';
import { authorizeCommitIssuance, authorizeCommitAccess } from '@/lib/commit-auth';
import { ProtocolWriteError, _internals as _pwInternals } from '@/lib/protocol-write';
import {
  buildGateCommitBindingFromIssueRequest,
  GATE_COMMIT_BINDING_VERSION,
  hashGateCommitBinding,
} from '@/lib/gate-commit-binding';

// Route handlers
import { POST as issueRoute } from '@/app/api/commit/issue/route';
import { POST as verifyRoute } from '@/app/api/commit/verify/route';
import { GET as keysRoute } from '@/app/api/commit/keys/route';
import { GET as statusRoute } from '@/app/api/commit/[commitId]/route';
import { POST as revokeRoute } from '@/app/api/commit/[commitId]/revoke/route';
import { POST as receiptRoute } from '@/app/api/commit/[commitId]/receipt/route';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeRequest(body) {
  return {
    json: () => Promise.resolve(body),
    headers: new Headers({ 'Content-Type': 'application/json' }),
  };
}

function makeParams(commitId) {
  return { params: Promise.resolve({ commitId }) };
}

const MOCK_COMMIT = {
  commit_id: 'epc_test_123',
  entity_id: 'test-entity',
  principal_id: null,
  counterparty_entity_id: null,
  delegation_id: null,
  action_type: 'transact',
  decision: 'allow',
  scope: null,
  max_value_usd: 500,
  context: null,
  nonce: 'nonce_abc',
  signature: 'sig_xyz',
  public_key: 'pk_123',
  expires_at: '2026-03-19T00:00:00.000Z',
  status: 'active',
  created_at: '2026-03-18T00:00:00.000Z',
  appeal_path: '/api/disputes/report',
};

const MOCK_AUTH = { entity: { entity_id: 'test-entity' } };

beforeEach(() => {
  vi.clearAllMocks();
  _pwInternals._idempotencyCache.clear();
  authenticateRequest.mockResolvedValue(MOCK_AUTH);
  authorizeCommitIssuance.mockResolvedValue({ authorized: true });
  authorizeCommitAccess.mockReturnValue({ authorized: true });
  commitInternals.getPublicKeyBase64.mockReturnValue('public-key-base64');
  commitInternals.getAllTrustedKeys.mockReturnValue([{ kid: 'ep-signing-key-1', publicKeyBase64: 'public-key-base64' }]);
  verifyCommit.mockResolvedValue({ valid: true, status: 'active', decision: 'allow', reasons: [] });
  routeDbState.gateReadError = null;
  routeDbState.consumeData = [{ gate_ref: 'epc_gate_allow' }];
  routeDbState.consumeError = null;
  routeDbState.revokedKeys = () => ({ data: [], error: null });
  const gateBindingHash = hashGateCommitBinding(buildGateCommitBindingFromIssueRequest({
    action_type: 'transact',
    entity_id: 'test-entity',
    gate_ref: 'epc_gate_allow',
  }));
  routeDbState.gateCommit = {
    commit_id: 'epc_gate_allow',
    entity_id: 'test-entity',
    action_type: 'transact',
    decision: 'allow',
    status: 'active',
    expires_at: '2099-01-01T00:00:00.000Z',
    kid: 'ep-signing-key-1',
    scope: {
      gate_binding_version: GATE_COMMIT_BINDING_VERSION,
      gate_binding_hash: gateBindingHash,
    },
    policy_snapshot: null,
  };
});

// ============================================================================
// GET /api/commit/keys
// ============================================================================

describe('GET /api/commit/keys — production-safe errors', () => {
  it('does not leak env var names or key-generation instructions on failure', async () => {
    commitInternals.getPublicKeyBase64.mockImplementation(() => {
      throw new Error('EP_COMMIT_SIGNING_KEY missing. Generate with node -e ...');
    });

    const res = await keysRoute();
    const data = await res.json();
    const serialized = JSON.stringify(data);

    expect(res.status).toBe(500);
    expect(data.detail).toBe('Commit signing keys are temporarily unavailable');
    expect(serialized).not.toMatch(/EP_COMMIT_SIGNING_KEY|node -e|private|seed/i);
  });
});

describe('GET /api/commit/keys — revoked keys', () => {
  beforeEach(() => {
    commitInternals.getAllTrustedKeys.mockReturnValue([
      { kid: 'old-key', publicKeyBase64: 'old-public-key' },
      { kid: 'new-key', publicKeyBase64: 'new-public-key' },
    ]);
  });

  it.each([
    [[], ['active', 'active']],
    [['old-key'], ['revoked', 'active']],
    [['new-key'], ['active', 'revoked']],
    [['old-key', 'new-key'], ['revoked', 'revoked']],
  ])('with %j revoked, lists the keys as %j', async (revoked, statuses) => {
    routeDbState.revokedKeys = () => ({
      data: revoked.map((kid) => ({ kid, revoked_at: '2026-12-30T00:00:00+00:00' })),
      error: null,
    });

    const res = await keysRoute();
    const { keys } = await res.json();

    expect(res.status).toBe(200);
    expect(mockServiceClient.from).toHaveBeenCalledWith('revoked_commit_keys');
    expect(keys).toEqual([
      { kid: 'old-key', algorithm: 'Ed25519', public_key_base64: 'old-public-key', status: statuses[0] },
      { kid: 'new-key', algorithm: 'Ed25519', public_key_base64: 'new-public-key', status: statuses[1] },
    ]);
  });

  it.each([
    ['returns an error', () => ({ data: null, error: { message: 'relation "revoked_commit_keys" is unreachable' } })],
    ['returns no rows object', () => ({ data: null, error: null })],
    ['throws', () => { throw new Error('connect ECONNREFUSED 10.0.0.7:5432'); }],
  ])('lists no key when the revocation lookup %s', async (_case, revokedKeys) => {
    routeDbState.revokedKeys = revokedKeys;

    const res = await keysRoute();
    const data = await res.json();

    expect(res.status).toBe(503);
    expect(data).toMatchObject({ status: 503, detail: 'Commit signing keys are temporarily unavailable' });
    expect(data).not.toHaveProperty('keys');
    expect(JSON.stringify(data)).not.toMatch(/active|public-key|revoked_commit_keys|ECONNREFUSED/);
  });

  it('publishes one rotation policy everywhere, and it does not vouch for what a revoked key signed', async () => {
    const { rotation_policy: policy } = await (await keysRoute()).json();
    const wellKnown = (name) => JSON.parse(readFileSync(new URL(`../public/.well-known/${name}`, import.meta.url), 'utf8'));

    expect(policy.revocation_mechanism).toContain('Accept nothing it signed');
    expect(policy.revocation_mechanism).not.toMatch(/remain verifiable|archived/);
    expect(wellKnown('ep-trust.json').signing_keys.rotation_policy).toEqual(policy);
    expect(wellKnown('ep-protocol.json').signing.rotation_policy).toEqual(policy);
  });
});

// ============================================================================
// POST /api/commit/issue
// ============================================================================

describe('POST /api/commit/issue — response shape', () => {
  it('returns { decision: string, commit: { commit_id, ... } }', async () => {
    issueCommit.mockResolvedValue(MOCK_COMMIT);

    const req = makeRequest({
      action_type: 'transact',
      entity_id: 'test-entity',
      gate_ref: 'epc_gate_allow',
    });

    const res = await issueRoute(req);
    const data = await res.json();

    // Top-level keys
    expect(data).toHaveProperty('decision');
    expect(data).toHaveProperty('commit');
    expect(typeof data.decision).toBe('string');
    expect(data.decision).toBe('allow');

    // Nested commit object
    expect(data.commit).toHaveProperty('commit_id');
    expect(data.commit).toHaveProperty('entity_id');
    expect(data.commit).toHaveProperty('action_type');
    expect(data.commit).toHaveProperty('decision');
    expect(data.commit).toHaveProperty('status');
    expect(data.commit).toHaveProperty('expires_at');
    expect(data.commit).toHaveProperty('created_at');
    expect(data.commit.commit_id).toBe('epc_test_123');
    expect(res.status).toBe(201);
  });

  it('decision matches commit.decision', async () => {
    issueCommit.mockResolvedValue({ ...MOCK_COMMIT, decision: 'deny' });

    const req = makeRequest({
      action_type: 'transact',
      entity_id: 'test-entity',
      gate_ref: 'epc_gate_allow',
    });

    const res = await issueRoute(req);
    const data = await res.json();

    expect(data.decision).toBe('deny');
    expect(data.commit.decision).toBe('deny');
  });

  it('writes context.gate_ref itself, and only for the decision it used up', async () => {
    issueCommit.mockResolvedValue(MOCK_COMMIT);

    await issueRoute(makeRequest({ action_type: 'transact', entity_id: 'test-entity', gate_ref: 'epc_gate_allow' }));
    expect(issueCommit.mock.calls.at(-1)[0].context).toEqual({ gate_ref: 'epc_gate_allow' });

    // A commit that only names a decision did not use it up, in either spelling.
    for (const named of [{ context: { gate_ref: 'epc_gate_allow', note: 'kept' } }, { gate_ref: 'epc_gate_allow' }]) {
      const res = await issueRoute(makeRequest({ action_type: 'install', entity_id: 'test-entity', ...named }));
      expect(res.status).toBe(201);
      expect(issueCommit.mock.calls.at(-1)[0].context).toEqual('context' in named ? { note: 'kept' } : {});
    }
  });

  it('refuses a REPLAYED gate_ref — one-time consumption (gate-bypass-via-replay fix)', async () => {
    issueCommit.mockResolvedValue(MOCK_COMMIT);
    routeDbState.consumeError = { code: '23505', message: 'duplicate key' };

    const req = makeRequest({
      action_type: 'transact',
      entity_id: 'test-entity',
      gate_ref: 'epc_gate_allow',
    });

    const res = await issueRoute(req);
    const data = await res.json();

    expect(res.status).toBe(403);
    expect(JSON.stringify(data)).toMatch(/gate_already_consumed/);
    // A replayed gate must NOT reach issuance.
    expect(issueCommit).not.toHaveBeenCalled();
  });

  it('refuses material action substitution under a valid gate_ref', async () => {
    issueCommit.mockResolvedValue(MOCK_COMMIT);

    const req = makeRequest({
      action_type: 'transact',
      entity_id: 'test-entity',
      gate_ref: 'epc_gate_allow',
      counterparty_entity_id: 'attacker-counterparty',
      max_value_usd: 1_000_000,
    });

    const res = await issueRoute(req);
    const data = await res.json();

    expect(res.status).toBe(403);
    expect(JSON.stringify(data)).toMatch(/gate_action_mismatch/);
    expect(mockServiceClient.rpc).not.toHaveBeenCalled();
    expect(issueCommit).not.toHaveBeenCalled();
  });

  it('refuses legacy gate references without exact-action binding', async () => {
    routeDbState.gateCommit = { ...routeDbState.gateCommit, scope: {} };

    const res = await issueRoute(makeRequest({
      action_type: 'transact',
      entity_id: 'test-entity',
      gate_ref: 'epc_gate_allow',
    }));
    const data = await res.json();

    expect(res.status).toBe(403);
    expect(JSON.stringify(data)).toMatch(/gate_binding_missing/);
    expect(issueCommit).not.toHaveBeenCalled();
  });

  it('refuses a gate that no longer verifies as active', async () => {
    verifyCommit.mockResolvedValue({
      valid: false,
      status: 'revoked',
      decision: 'allow',
      reasons: ['revoked'],
    });

    const res = await issueRoute(makeRequest({
      action_type: 'transact',
      entity_id: 'test-entity',
      gate_ref: 'epc_gate_allow',
    }));

    expect(res.status).toBe(403);
    expect(issueCommit).not.toHaveBeenCalled();
  });

  it('fails closed when gate verification storage is unavailable', async () => {
    verifyCommit.mockRejectedValue(new ProtocolWriteError('database relation missing', {
      status: 503,
      code: 'COMMIT_VERIFY_DB_ERROR',
    }));

    const res = await issueRoute(makeRequest({
      action_type: 'transact',
      entity_id: 'test-entity',
      gate_ref: 'epc_gate_allow',
    }));
    const data = await res.json();

    expect(res.status).toBe(503);
    expect(JSON.stringify(data)).toMatch(/gate_verify_unavailable/);
    expect(JSON.stringify(data)).not.toMatch(/relation missing/i);
    expect(issueCommit).not.toHaveBeenCalled();
  });

  it('refuses when the atomic database recheck sees stale or revoked state', async () => {
    routeDbState.consumeError = { code: 'P0005', message: 'GATE_NOT_ACTIVE' };

    const res = await issueRoute(makeRequest({
      action_type: 'transact',
      entity_id: 'test-entity',
      gate_ref: 'epc_gate_allow',
    }));

    expect(res.status).toBe(403);
    expect(issueCommit).not.toHaveBeenCalled();
  });
});

// ============================================================================
// POST /api/commit/verify
// ============================================================================

const COMMIT_ID = `epc_${'0'.repeat(32)}`;

describe('POST /api/commit/verify — response shape', () => {
  it('returns { valid: boolean, status: string, commit_id is NOT present, ... }', async () => {
    verifyCommit.mockResolvedValue({
      valid: true,
      status: 'active',
      decision: 'allow',
      expires_at: '2026-03-19T00:00:00.000Z',
      reasons: [],
      entity_id: 'test-entity',
      action_type: 'transact',
      scope: null,
    });

    const req = makeRequest({ commit_id: COMMIT_ID });
    const res = await verifyRoute(req);
    const data = await res.json();

    expect(data).toHaveProperty('valid', true);
    expect(data).toHaveProperty('status', 'active');
    expect(data).toHaveProperty('decision', 'allow');
    expect(data).toHaveProperty('expires_at');
    expect(data).toHaveProperty('reasons');
    // Minimum disclosure: verify MUST NOT expose entity_id, action_type, or scope
    expect(data).not.toHaveProperty('entity_id');
    expect(data).not.toHaveProperty('action_type');
    expect(data).not.toHaveProperty('scope');

    // The verify route does NOT return commit_id in the response body
    // MCP handler should use args.commit_id instead
    expect(data).not.toHaveProperty('commit_id');

    expect(res.status).toBe(200);
  });

  it('does not leak DB or ORM details from protocol verification failures', async () => {
    verifyCommit.mockRejectedValue(new ProtocolWriteError(
      'Commit verification failed — DB error: relation public.commits missing; Prisma schema cache stale',
      { status: 500, code: 'COMMIT_VERIFY_DB_ERROR' },
    ));

    const req = makeRequest({ commit_id: COMMIT_ID });
    const res = await verifyRoute(req);
    const data = await res.json();
    const serialized = JSON.stringify(data);

    expect(res.status).toBe(500);
    expect(data.detail).toBe('Commit verification failed');
    expect(serialized).not.toMatch(/public\.commits|Prisma|PostgreSQL|schema cache/i);
  });
});

// ============================================================================
// GET /api/commit/[commitId]
// ============================================================================

describe('GET /api/commit/[commitId] — response shape', () => {
  it('returns { commit: { commit_id, status, ... } }', async () => {
    getCommitStatus.mockResolvedValue(MOCK_COMMIT);

    const req = makeRequest({});
    const res = await statusRoute(req, makeParams('epc_test_123'));
    const data = await res.json();

    // Top-level: only { commit }
    expect(data).toHaveProperty('commit');
    expect(data).not.toHaveProperty('commit_id');
    expect(data).not.toHaveProperty('status');

    // Nested commit
    expect(data.commit).toHaveProperty('commit_id', 'epc_test_123');
    expect(data.commit).toHaveProperty('status', 'active');
    expect(data.commit).toHaveProperty('action_type', 'transact');
    expect(data.commit).toHaveProperty('entity_id', 'test-entity');
    expect(data.commit).toHaveProperty('decision', 'allow');
    expect(data.commit).toHaveProperty('expires_at');

    expect(res.status).toBe(200);
  });

  it('returns 404 when commit not found', async () => {
    getCommitStatus.mockResolvedValue(null);

    const req = makeRequest({});
    const res = await statusRoute(req, makeParams('epc_nonexistent'));

    expect(res.status).toBe(404);
  });
});

// ============================================================================
// POST /api/commit/[commitId]/revoke
// ============================================================================

describe('POST /api/commit/[commitId]/revoke — response shape', () => {
  it('returns { commit_id, status: "revoked", revoked_at }', async () => {
    getCommitStatus.mockResolvedValue(MOCK_COMMIT);
    revokeCommit.mockResolvedValue({ commit_id: 'epc_test_123' });

    const req = makeRequest({ reason: 'No longer needed' });
    const res = await revokeRoute(req, makeParams('epc_test_123'));
    const data = await res.json();

    expect(data).toHaveProperty('commit_id', 'epc_test_123');
    expect(data).toHaveProperty('status', 'revoked');
    expect(data).toHaveProperty('revoked_at');

    // Verify revoked_at is a valid ISO timestamp
    expect(new Date(data.revoked_at).toISOString()).toBe(data.revoked_at);

    expect(res.status).toBe(200);
  });
});

// ============================================================================
// Event log: who issued, checked and revoked
// ============================================================================

describe('commit events name the authenticated caller', () => {
  const CALLER_ROW_ID = '00000000-0000-4000-8000-00000000000a';

  /** [command, actor] of every event the routes appended. */
  const loggedActors = () => mockServiceClient.from.mock.calls.flatMap(([table], call) => (
    table === 'protocol_events'
      ? ['insert', 'upsert'].flatMap((write) => mockServiceClient.from.mock.results[call].value[write].mock.calls)
        .map(([event]) => [event.command_type, event.actor_authority_id])
      : []
  ));

  beforeEach(() => {
    authenticateRequest.mockResolvedValue({
      entity: { id: CALLER_ROW_ID, entity_id: 'test-entity' },
      permissions: ['write'],
    });
  });

  it('records the caller when a commit is issued and its gate_ref is checked', async () => {
    issueCommit.mockResolvedValue(MOCK_COMMIT);

    const res = await issueRoute(makeRequest({
      action_type: 'transact',
      entity_id: 'test-entity',
      gate_ref: 'epc_gate_allow',
    }));

    expect(res.status).toBe(201);
    expect(loggedActors()).toEqual([
      ['verify_commit', CALLER_ROW_ID],
      ['issue_commit', CALLER_ROW_ID],
    ]);
  });

  it('records the caller when a commit is revoked', async () => {
    getCommitStatus.mockResolvedValue(MOCK_COMMIT);
    revokeCommit.mockResolvedValue({ success: true, commit_id: 'epc_test_123' });

    const res = await revokeRoute(makeRequest({ reason: 'policy_change' }), makeParams('epc_test_123'));

    expect(res.status).toBe(200);
    expect(loggedActors()).toEqual([['revoke_commit', CALLER_ROW_ID]]);
  });
});

// ============================================================================
// POST /api/commit/[commitId]/receipt
// ============================================================================

describe('POST /api/commit/[commitId]/receipt — response shape', () => {
  it('returns { commit_id, status: "fulfilled", receipt_id }', async () => {
    getCommitStatus.mockResolvedValue(MOCK_COMMIT);
    bindReceiptToCommit.mockResolvedValue({
      commit_id: 'epc_test_123',
      receipt_id: 'ep_rcpt_abc',
    });
    fulfillCommit.mockResolvedValue({});

    const req = makeRequest({ receipt_id: 'ep_rcpt_abc' });
    const res = await receiptRoute(req, makeParams('epc_test_123'));
    const data = await res.json();

    expect(data).toHaveProperty('commit_id', 'epc_test_123');
    expect(data).toHaveProperty('status', 'fulfilled');
    expect(data).toHaveProperty('receipt_id', 'ep_rcpt_abc');

    expect(res.status).toBe(200);
  });

  it('returns 400 when receipt_id is missing', async () => {
    getCommitStatus.mockResolvedValue(MOCK_COMMIT);

    const req = makeRequest({});
    const res = await receiptRoute(req, makeParams('epc_test_123'));

    expect(res.status).toBe(400);
  });

  it.each([
    [404, 'RECEIPT_NOT_FOUND', 'Receipt not found'],
    [409, 'RECEIPT_ENTITY_MISMATCH', 'The receipt is about another entity than this commit'],
  ])('answers %i and leaves the commit open when the library refuses the receipt (%s)', async (status, code, message) => {
    getCommitStatus.mockResolvedValue(MOCK_COMMIT);
    bindReceiptToCommit.mockRejectedValue(new CommitError(message, status, code));

    const res = await receiptRoute(makeRequest({ receipt_id: 'no-such-receipt' }), makeParams('epc_test_123'));

    expect(res.status).toBe(status);
    expect(await res.json()).toMatchObject({
      type: `https://emiliaprotocol.ai/errors/${code.toLowerCase()}`, status, detail: message,
    });
    expect(fulfillCommit).not.toHaveBeenCalled();
  });

  it('answers 500 without the message of the database', async () => {
    getCommitStatus.mockResolvedValue(MOCK_COMMIT);
    bindReceiptToCommit.mockRejectedValue(
      new CommitError('Failed to bind receipt: relation "secret_table" does not exist', 500, 'DB_ERROR'));

    const res = await receiptRoute(makeRequest({ receipt_id: 'ep_rcpt_abc' }), makeParams('epc_test_123'));

    expect(res.status).toBe(500);
    expect(await res.text()).not.toContain('secret_table');
    expect(fulfillCommit).not.toHaveBeenCalled();
  });
});
