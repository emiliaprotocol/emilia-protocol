/**
 * EMILIA Protocol — EP Commit Tests
 *
 * Tests for the EP Commit system: signed pre-action authorization tokens.
 * Covers issueCommit, verifyCommit, revokeCommit, fulfillCommit,
 * bindReceiptToCommit, and the state machine lifecycle.
 *
 * Uses vi.mock to mock Supabase, canonical-evaluator, and delegation
 * dependencies so no real DB or network calls are made.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';

// ============================================================================
// Supabase mock helpers (same pattern as other EP tests)
// ============================================================================

function makeChain(resolveValue) {
  const chain = {
    select: vi.fn().mockReturnThis(),
    eq: vi.fn().mockReturnThis(),
    neq: vi.fn().mockReturnThis(),
    in: vi.fn().mockReturnThis(),
    is: vi.fn().mockReturnThis(),
    order: vi.fn().mockReturnThis(),
    limit: vi.fn().mockReturnThis(),
    insert: vi.fn().mockResolvedValue(resolveValue),
    update: vi.fn().mockReturnThis(),
    single: vi.fn().mockResolvedValue(resolveValue),
    maybeSingle: vi.fn().mockResolvedValue(resolveValue),
    then: (resolve) => Promise.resolve(resolveValue).then(resolve),
  };
  return chain;
}

// ============================================================================
// Mock dependencies
// ============================================================================

const mockGetServiceClient = vi.fn();
const mockCanonicalEvaluate = vi.fn();
const mockVerifyDelegation = vi.fn();

vi.mock('../lib/supabase.js', () => ({
  getServiceClient: (...args) => mockGetServiceClient(...args),
}));

vi.mock('../lib/canonical-evaluator.js', () => ({
  canonicalEvaluate: (...args) => mockCanonicalEvaluate(...args),
}));

vi.mock('../lib/delegation.js', () => ({
  verifyDelegation: (...args) => mockVerifyDelegation(...args),
}));

// Import after mocks
import {
  issueCommit,
  verifyCommit,
  revokeCommit,
  fulfillCommit,
  bindReceiptToCommit,
  _internals,
  _resetForTesting,
} from '../lib/commit.js';

// ============================================================================
// Helper: build a mock Supabase client that returns specified data
// ============================================================================

function buildMockDb(commitRecord = null, {
  insertError = null,
  updateError = null,
  revokedKid = false,
  revokedKidError = null,
} = {}) {
  const readChain = makeChain({ data: commitRecord, error: null });
  const writeInsertChain = makeChain({ data: null, error: insertError });

  const updateChain = {
    eq: vi.fn().mockReturnThis(),
    select: vi.fn().mockReturnThis(),
    single: vi.fn().mockResolvedValue({
      data: commitRecord ? { ...commitRecord, status: 'fulfilled', fulfilled_at: new Date().toISOString() } : null,
      error: updateError,
    }),
    maybeSingle: vi.fn().mockResolvedValue({ data: null, error: updateError }),
    then: (resolve) => Promise.resolve({ data: updateError ? null : [commitRecord], error: updateError }).then(resolve),
  };

  const fromFn = vi.fn((table) => {
    // T6: the emergency commit-key revocation lookup. Default to "not revoked"
    // so it doesn't shadow the signature/status assertions; revocation behavior
    // is exercised in its own test below.
    if (table === 'revoked_commit_keys') {
      return makeChain({
        data: revokedKid ? { kid: 'ep-signing-key-1' } : null,
        error: revokedKidError,
      });
    }
    return {
      select: (...args) => {
        readChain.select(...args);
        return readChain;
      },
      insert: writeInsertChain.insert,
      update: (...args) => {
        return updateChain;
      },
    };
  });

  return { from: fromFn };
}

/** Default mock evaluation result — no policyResult => review (safe default) */
function mockEvaluation(overrides = {}) {
  return {
    score: 0.8,
    confidence: 0.9,
    profile: { history_length: 10 },
    anomaly: null,
    policyResult: null,
    error: null,
    ...overrides,
  };
}

// ============================================================================
// 1. issueCommit
// ============================================================================

describe('issueCommit', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _resetForTesting();
    // Default: evaluation succeeds with policy pass => allow
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({
      policyResult: { pass: true, failures: [], warnings: [] },
    }));
    // Default: Supabase returns a mock client
    mockGetServiceClient.mockReturnValue(buildMockDb());
  });

  it('issues a commit with valid params and returns epc_ prefixed ID', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit.commit_id).toMatch(/^epc_/);
    expect(commit.commit_id.length).toBeGreaterThan(4);
  });

  it('signs through a registered KMS/HSM custody signer when EP_KEY_CUSTODY_MODE=kms', async () => {
    const cryptoMod = await import('node:crypto');
    const { createExternalCustodySigner, registerCustodySigner, clearCustodySigner } = await import('../lib/key-custody.js');
    const { publicKey, privateKey } = cryptoMod.generateKeyPairSync('ed25519');
    const spkiB64u = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
    const prevMode = process.env.EP_KEY_CUSTODY_MODE;
    const prevKey = process.env.EP_KMS_KEY_ID;
    process.env.EP_KEY_CUSTODY_MODE = 'kms';
    process.env.EP_KMS_KEY_ID = 'arn:test-kms';
    registerCustodySigner(createExternalCustodySigner({
      mode: 'kms', keyId: 'arn:test-kms',
      sign: async (bytes) => cryptoMod.sign(null, Buffer.from(bytes), privateKey).toString('base64url'),
      getPublicKey: () => spkiB64u,
    }));
    try {
      const commit = await issueCommit({ entity_id: 'entity-kms', action_type: 'install' });
      expect(commit.kid).toBe('arn:test-kms'); // signed through KMS, not the env key
      expect(typeof commit.signature).toBe('string');
      const raw = Buffer.from(spkiB64u, 'base64url');
      expect(commit.public_key).toBe(raw.subarray(raw.length - 32).toString('base64'));
    } finally {
      clearCustodySigner();
      if (prevMode === undefined) delete process.env.EP_KEY_CUSTODY_MODE; else process.env.EP_KEY_CUSTODY_MODE = prevMode;
      if (prevKey === undefined) delete process.env.EP_KMS_KEY_ID; else process.env.EP_KMS_KEY_ID = prevKey;
    }
  });

  it('fails closed when EP_KEY_CUSTODY_MODE=kms but no custody signer is registered', async () => {
    const { clearCustodySigner } = await import('../lib/key-custody.js');
    const prevMode = process.env.EP_KEY_CUSTODY_MODE;
    process.env.EP_KEY_CUSTODY_MODE = 'kms';
    process.env.EP_KMS_KEY_ID = 'arn:test-kms';
    clearCustodySigner();
    try {
      await expect(issueCommit({ entity_id: 'e', action_type: 'install' })).rejects.toThrow(/custody/i);
    } finally {
      if (prevMode === undefined) delete process.env.EP_KEY_CUSTODY_MODE; else process.env.EP_KEY_CUSTODY_MODE = prevMode;
      delete process.env.EP_KMS_KEY_ID;
    }
  });

  it('decision is review when no policyResult exists (regardless of high score)', async () => {
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({ score: 0.8, policyResult: null }));

    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit.decision).toBe('review');
  });

  it('decision is review when no policyResult exists (mid-range score)', async () => {
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({ score: 0.45, policyResult: null }));

    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'connect',
    });

    expect(commit.decision).toBe('review');
  });

  it('decision is review when no policyResult exists (low score)', async () => {
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({ score: 0.1, policyResult: null }));

    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'transact',
    });

    expect(commit.decision).toBe('review');
  });

  it('REGRESSION: score 50 (0-100 scale) without policyResult does NOT become allow', async () => {
    // computeTrustProfile returns score: 50 on 0-100 scale for no-receipt entities.
    // Previously, 50 >= 0.6 was true, so this would incorrectly allow.
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({ score: 50, policyResult: null }));

    const commit = await issueCommit({
      entity_id: 'entity-no-receipts',
      action_type: 'install',
    });

    expect(commit.decision).toBe('review');
    expect(commit.decision).not.toBe('allow');
  });

  it('INVARIANT: commit without policy always returns review', async () => {
    // No matter what score is returned, absence of policyResult must yield review
    for (const score of [0, 0.1, 0.3, 0.5, 0.6, 0.8, 1.0, 50, 100]) {
      mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({ score, policyResult: null }));

      const commit = await issueCommit({
        entity_id: 'entity-invariant',
        action_type: 'install',
      });

      expect(commit.decision).toBe('review');
    }
  });

  it('commit contains all required fields from the runtime schema', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    const requiredFields = [
      'commit_id', 'entity_id', 'principal_id', 'counterparty_entity_id',
      'delegation_id', 'action_type', 'decision', 'scope', 'max_value_usd',
      'context', 'policy_snapshot', 'nonce', 'signature', 'public_key',
      'expires_at', 'status', 'evaluation_result', 'created_at',
    ];

    for (const field of requiredFields) {
      expect(commit).toHaveProperty(field);
    }
  });

  it('commit does NOT contain a version field', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit).not.toHaveProperty('version');
  });

  it('uses created_at (not issued_at) as the timestamp field', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit).toHaveProperty('created_at');
    expect(commit).not.toHaveProperty('issued_at');
  });

  it('signature is present and non-empty (Ed25519 base64)', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit.signature).toBeDefined();
    expect(typeof commit.signature).toBe('string');
    expect(commit.signature.length).toBeGreaterThan(0);
  });

  it('public_key is present (base64 32-byte Ed25519 key)', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit.public_key).toBeDefined();
    const keyBytes = Buffer.from(commit.public_key, 'base64');
    expect(keyBytes.length).toBe(32);
  });

  it('nonce is 32 bytes hex (64 chars)', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit.nonce).toMatch(/^[a-f0-9]{64}$/);
  });

  it('expiry is ~10 minutes after created_at by default', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    const createdAt = new Date(commit.created_at).getTime();
    const expiresAt = new Date(commit.expires_at).getTime();
    const diffMinutes = (expiresAt - createdAt) / (60 * 1000);

    expect(diffMinutes).toBeCloseTo(10, 0);
  });

  it('expiry is clamped to 5-15 minute range', async () => {
    // Try 1 minute — should clamp to 5
    const commit1 = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
      expiry_ms: 1 * 60_000,
    });
    const diff1 = (new Date(commit1.expires_at) - new Date(commit1.created_at)) / 60_000;
    expect(diff1).toBeCloseTo(5, 0);

    // Try 30 minutes — should clamp to 15
    const commit2 = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
      expiry_ms: 30 * 60_000,
    });
    const diff2 = (new Date(commit2.expires_at) - new Date(commit2.created_at)) / 60_000;
    expect(diff2).toBeCloseTo(15, 0);
  });

  it('status is "active" on issuance', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit.status).toBe('active');
  });

  it('max_value_usd is advisory — included in commit but does not affect decision logic', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'transact',
      max_value_usd: 500,
    });

    expect(commit.max_value_usd).toBe(500);
  });

  it('evaluation_result contains score, confidence, profile, anomaly', async () => {
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit.evaluation_result).toHaveProperty('score');
    expect(commit.evaluation_result).toHaveProperty('confidence');
    expect(commit.evaluation_result).toHaveProperty('profile');
    expect(commit.evaluation_result).toHaveProperty('anomaly');
  });

  it('throws on invalid action_type', async () => {
    await expect(
      issueCommit({
        entity_id: 'entity-123',
        action_type: 'purchase',
      })
    ).rejects.toThrow('action_type must be one of');
  });

  it('only accepts canonical action types: install, connect, delegate, transact', async () => {
    for (const action of ['install', 'connect', 'delegate', 'transact']) {
      const commit = await issueCommit({
        entity_id: 'entity-123',
        action_type: action,
      });
      expect(commit.action_type).toBe(action);
    }

    // Old types should be rejected
    for (const oldAction of ['purchase', 'delegation', 'tool_invocation', 'api_call', 'transfer']) {
      await expect(
        issueCommit({ entity_id: 'entity-123', action_type: oldAction })
      ).rejects.toThrow('action_type must be one of');
    }
  });

  it('throws on missing entity_id', async () => {
    await expect(
      issueCommit({
        entity_id: '',
        action_type: 'install',
      })
    ).rejects.toThrow('entity_id is required');

    await expect(
      issueCommit({
        action_type: 'install',
      })
    ).rejects.toThrow('entity_id is required');
  });

  it('verifies delegation when delegation_id is provided', async () => {
    mockVerifyDelegation.mockResolvedValue({ valid: true, action_permitted: true });

    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'delegate',
      delegation_id: 'del_abc',
    });

    expect(mockVerifyDelegation).toHaveBeenCalledWith('del_abc', 'delegate');
    expect(commit.delegation_id).toBe('del_abc');
  });

  it.each([
    ['above the limit of the delegation', 1500, /exceeds the delegation limit of 1000 USD/],
    ['without a value under a limited delegation', undefined, /states no value/],
  ])('refuses a commit %s', async (_, max_value_usd, reason) => {
    mockVerifyDelegation.mockResolvedValue({ valid: true, action_permitted: true, max_value_usd: 1000 });

    const refused = issueCommit({ entity_id: 'entity-123', action_type: 'install', delegation_id: 'del_abc', max_value_usd });

    await expect(refused).rejects.toMatchObject({ code: 'DELEGATION_LIMIT_EXCEEDED', status: 403 });
    await expect(issueCommit({ entity_id: 'entity-123', action_type: 'install', delegation_id: 'del_abc', max_value_usd }))
      .rejects.toThrow(reason);
  });

  it('issues a commit within the limit of the delegation', async () => {
    mockVerifyDelegation.mockResolvedValue({ valid: true, action_permitted: true, max_value_usd: 1000 });

    const commit = await issueCommit({ entity_id: 'entity-123', action_type: 'install', delegation_id: 'del_abc', max_value_usd: 900 });

    expect(commit.max_value_usd).toBe(900);
  });

  it('throws when delegation is invalid', async () => {
    mockVerifyDelegation.mockResolvedValue({ valid: false, reason: 'expired delegation' });

    await expect(
      issueCommit({
        entity_id: 'entity-123',
        action_type: 'install',
        delegation_id: 'del_invalid',
      })
    ).rejects.toThrow('Delegation invalid');
  });

  it('policy result pass=true yields allow decision', async () => {
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({
      policyResult: { pass: true, failures: [], warnings: [] },
    }));

    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit.decision).toBe('allow');
  });

  it('policy result pass=false with failures yields deny', async () => {
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({
      policyResult: { pass: false, failures: ['too_risky'], warnings: [] },
    }));

    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit.decision).toBe('deny');
  });

  it('policy result pass=false with only warnings yields review', async () => {
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({
      policyResult: { pass: false, failures: [], warnings: ['low_history'] },
    }));

    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    expect(commit.decision).toBe('review');
  });
});

// ============================================================================
// 2. verifyCommit
// ============================================================================

describe('verifyCommit', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _resetForTesting();
  });

  it('valid active commit returns { valid: true }', async () => {
    // Issue a real commit first so signature is valid
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({
      policyResult: { pass: true, failures: [], warnings: [] },
    }));
    // For issueCommit — provide a mock DB so the insert succeeds
    mockGetServiceClient.mockReturnValue(buildMockDb());
    const commit = await issueCommit({
      entity_id: 'entity-123',
      action_type: 'install',
    });

    // For verifyCommit — return the commit from DB
    const db = buildMockDb(commit);
    mockGetServiceClient.mockReturnValue(db);

    const result = await verifyCommit(commit.commit_id);
    expect(result.valid).toBe(true);
    expect(result.status).toBe('active');
    expect(result.decision).toBe('allow');
  });

  it('T6: revoked signing kid returns { valid: false, reasons: ["kid_revoked"] } despite a valid signature', async () => {
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({
      policyResult: { pass: true, failures: [], warnings: [] },
    }));
    mockGetServiceClient.mockReturnValue(buildMockDb());
    const commit = await issueCommit({ entity_id: 'entity-123', action_type: 'install' });

    // Same valid commit, but its kid is now in revoked_commit_keys.
    const db = buildMockDb(commit, { revokedKid: true });
    mockGetServiceClient.mockReturnValue(db);

    const result = await verifyCommit(commit.commit_id);
    expect(result.valid).toBe(false);
    expect(result.reasons).toContain('kid_revoked');
  });

  it('fails closed when signing-key revocation state cannot be read', async () => {
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({
      policyResult: { pass: true, failures: [], warnings: [] },
    }));
    mockGetServiceClient.mockReturnValue(buildMockDb());
    const commit = await issueCommit({ entity_id: 'entity-123', action_type: 'install' });

    mockGetServiceClient.mockReturnValue(buildMockDb(commit, {
      revokedKidError: { code: 'PGRST000', message: 'revocation store unavailable' },
    }));

    await expect(verifyCommit(commit.commit_id)).rejects.toMatchObject({
      code: 'COMMIT_KEY_REVOCATION_CHECK_FAILED',
      status: 503,
    });
  });

  it('fails closed when durable nonce replay state cannot be read', async () => {
    mockCanonicalEvaluate.mockResolvedValue(mockEvaluation({
      policyResult: { pass: true, failures: [], warnings: [] },
    }));
    mockGetServiceClient.mockReturnValue(buildMockDb());
    const commit = await issueCommit({ entity_id: 'entity-123', action_type: 'install' });

    let commitRead = 0;
    mockGetServiceClient.mockReturnValue({
      from(table) {
        if (table === 'revoked_commit_keys') {
          return makeChain({ data: null, error: null });
        }
        commitRead += 1;
        return commitRead === 1
          ? makeChain({ data: commit, error: null })
          : makeChain({ data: null, error: { code: 'PGRST000', message: 'replay store unavailable' } });
      },
    });

    await expect(verifyCommit(commit.commit_id)).rejects.toMatchObject({
      code: 'COMMIT_REPLAY_CHECK_FAILED',
      status: 503,
    });
  });

  it('expired commit returns { valid: false, status: "expired" }', async () => {
    const pastExpiry = new Date(Date.now() - 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_expired',
      status: 'active',
      expires_at: pastExpiry,
      decision: 'allow',
      created_at: new Date(Date.now() - 20 * 60 * 1000).toISOString(),
    });
    mockGetServiceClient.mockReturnValue(db);

    const result = await verifyCommit('epc_expired');
    expect(result.valid).toBe(false);
    expect(result.status).toBe('expired');
  });

  it('revoked commit returns { valid: false, status: "revoked" }', async () => {
    const futureExpiry = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_revoked',
      status: 'revoked',
      expires_at: futureExpiry,
      decision: 'allow',
    });
    mockGetServiceClient.mockReturnValue(db);

    const result = await verifyCommit('epc_revoked');
    expect(result.valid).toBe(false);
    expect(result.status).toBe('revoked');
  });

  it('unknown commit_id returns { valid: false, status: "not_found" }', async () => {
    const db = buildMockDb(null);
    mockGetServiceClient.mockReturnValue(db);

    const result = await verifyCommit('epc_nonexistent');
    expect(result.valid).toBe(false);
    expect(result.status).toBe('not_found');
  });

  it('verification response includes reasons array', async () => {
    const db = buildMockDb(null);
    mockGetServiceClient.mockReturnValue(db);

    const result = await verifyCommit('epc_nonexistent');
    expect(result).toHaveProperty('reasons');
    expect(Array.isArray(result.reasons)).toBe(true);
  });

  it('fulfilled commit returns { valid: false, status: "fulfilled" }', async () => {
    const futureExpiry = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_fulfilled',
      status: 'fulfilled',
      expires_at: futureExpiry,
      decision: 'allow',
    });
    mockGetServiceClient.mockReturnValue(db);

    const result = await verifyCommit('epc_fulfilled');
    expect(result.valid).toBe(false);
    expect(result.status).toBe('fulfilled');
  });

  it('invalid signature returns { valid: false } with signature failure reason', async () => {
    const futureExpiry = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_badsig',
      entity_id: 'entity-123',
      principal_id: null,
      counterparty_entity_id: null,
      delegation_id: null,
      action_type: 'install',
      decision: 'allow',
      scope: null,
      max_value_usd: null,
      context: null,
      nonce: 'a'.repeat(64),
      signature: 'invalidsignaturedata',
      public_key: Buffer.alloc(32).toString('base64'),
      expires_at: futureExpiry,
      created_at: new Date().toISOString(),
      status: 'active',
    });
    mockGetServiceClient.mockReturnValue(db);

    const result = await verifyCommit('epc_badsig');
    expect(result.valid).toBe(false);
    expect(result.reasons).toContain('invalid_signature');
  });
});

// ============================================================================
// 3. revokeCommit
// ============================================================================

describe('revokeCommit', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _resetForTesting();
  });

  it('active commit can be revoked', async () => {
    const futureExpiry = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_active',
      status: 'active',
      expires_at: futureExpiry,
    });
    mockGetServiceClient.mockReturnValue(db);

    const result = await revokeCommit('epc_active', 'policy change');
    expect(result.success).toBe(true);
    expect(result.commit_id).toBe('epc_active');
  });

  it('requires a reason for revocation', async () => {
    await expect(revokeCommit('epc_active')).rejects.toThrow('reason is required');
  });

  it('fulfilled commit cannot be revoked (terminal state)', async () => {
    const futureExpiry = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_fulfilled',
      status: 'fulfilled',
      expires_at: futureExpiry,
    });
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      revokeCommit('epc_fulfilled', 'some reason')
    ).rejects.toThrow('terminal states are immutable');
  });

  it('already revoked commit cannot be revoked again (terminal state)', async () => {
    const db = buildMockDb({
      commit_id: 'epc_revoked',
      status: 'revoked',
    });
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      revokeCommit('epc_revoked', 'some reason')
    ).rejects.toThrow('terminal states are immutable');
  });
});

// ============================================================================
// 4. fulfillCommit
// ============================================================================

describe('fulfillCommit', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _resetForTesting();
  });

  it('active commit can be fulfilled', async () => {
    const futureExpiry = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_active',
      status: 'active',
      expires_at: futureExpiry,
    });
    mockGetServiceClient.mockReturnValue(db);

    const result = await fulfillCommit('epc_active');
    expect(result).toBeDefined();
  });

  it('revoked commit cannot be fulfilled (terminal state)', async () => {
    const futureExpiry = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_revoked',
      status: 'revoked',
      expires_at: futureExpiry,
    });
    mockGetServiceClient.mockReturnValue(db);

    await expect(fulfillCommit('epc_revoked')).rejects.toThrow('terminal states are immutable');
  });

  it('expired commit cannot be fulfilled', async () => {
    const pastExpiry = new Date(Date.now() - 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_expired',
      status: 'active',
      expires_at: pastExpiry,
    });
    mockGetServiceClient.mockReturnValue(db);

    await expect(fulfillCommit('epc_expired')).rejects.toThrow(/expired/i);
  });
});

// ============================================================================
// 5. State machine
// ============================================================================

describe('state machine', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _resetForTesting();
  });

  it('active -> expired via auto-expire on verify', async () => {
    const pastExpiry = new Date(Date.now() - 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_sm1',
      status: 'active',
      expires_at: pastExpiry,
      decision: 'allow',
      created_at: new Date(Date.now() - 20 * 60_000).toISOString(),
    });
    mockGetServiceClient.mockReturnValue(db);

    const result = await verifyCommit('epc_sm1');
    expect(result.valid).toBe(false);
    expect(result.status).toBe('expired');
  });

  it('fulfilled -> revoked fails (terminal)', async () => {
    const futureExpiry = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    const db = buildMockDb({
      commit_id: 'epc_sm2',
      status: 'fulfilled',
      expires_at: futureExpiry,
    });
    mockGetServiceClient.mockReturnValue(db);

    await expect(revokeCommit('epc_sm2', 'test')).rejects.toThrow('terminal states are immutable');
  });
});

// ============================================================================
// 6. bindReceiptToCommit
// ============================================================================

/**
 * Mock DB for bindReceiptToCommit whose commit-status read returns `status`,
 * whose UPDATE reports `affectedRows` rows changed, and which exposes the
 * update spy so a test can assert whether any mutation was even attempted.
 *
 * The commit is one of `entity-1`. Unless a test says otherwise, the receipt
 * exists and is about that entity. `failing` names a table that cannot be read.
 */
function buildBindMockDb(status, {
  affectedRows = 1, updateError = null, existingReceiptId = null,
  commitEntity = 'entity-1', delegationId = null, delegation = null,
  receipt = { entity_id: 'row-of-entity-1' }, entities = [{ id: 'row-of-entity-1' }], failing = null,
} = {}) {
  const reads = {
    commits: status
      ? { commit_id: 'epc_bind', status, receipt_id: existingReceiptId, entity_id: commitEntity, delegation_id: delegationId }
      : null,
    receipts: receipt,
    delegations: delegation,
    entities,
  };
  const chains = Object.fromEntries(Object.entries(reads).map(([table, data]) => [table, makeChain(
    table === failing ? { data: null, error: { message: 'relation "secret_table" does not exist' } } : { data, error: null },
  )]));
  const updateResult = {
    data: Array.from({ length: affectedRows }, () => ({ commit_id: 'epc_bind' })),
    error: updateError,
  };
  const updateChain = {
    eq: vi.fn().mockReturnThis(),
    is: vi.fn().mockReturnThis(),
    select: vi.fn().mockReturnThis(),
    then: (resolve) => Promise.resolve(updateResult).then(resolve),
  };
  const updateSpy = vi.fn(() => updateChain);
  const db = {
    from: vi.fn((table) => ({
      select: (...args) => { chains[table].select(...args); return chains[table]; },
      update: updateSpy,
    })),
  };
  return { db, updateSpy, updateChain, chains };
}

describe('bindReceiptToCommit', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    _resetForTesting();
  });

  it('links receipt_id to an active commit', async () => {
    const { db, updateSpy } = buildBindMockDb('active', { affectedRows: 1 });
    mockGetServiceClient.mockReturnValue(db);

    const result = await bindReceiptToCommit('epc_bind1', 'receipt_xyz');
    expect(result.success).toBe(true);
    expect(result.receipt_id).toBe('receipt_xyz');
    expect(result.commit_id).toBe('epc_bind1');
    // Legit path performs the bind mutation.
    expect(updateSpy).toHaveBeenCalledWith({ receipt_id: 'receipt_xyz' });
  });

  // SECURITY REGRESSION (Sentrix, high / state-integrity): a fulfilled commit is
  // terminal — its authorization->receipt link is append-only. Binding a new
  // receipt must be REFUSED and must NOT overwrite/persist anything.
  it('refuses to rebind a fulfilled commit and performs no mutation', async () => {
    const { db, updateSpy } = buildBindMockDb('fulfilled', { existingReceiptId: 'receipt_original' });
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      bindReceiptToCommit('epc_bind2', 'receipt_attacker')
    ).rejects.toMatchObject({ code: 'INVALID_STATE_FOR_RECEIPT', status: 409 });

    // The mutation is guarded, not the response: no UPDATE is ever issued, so
    // the already-recorded receipt_id cannot be overwritten.
    expect(updateSpy).not.toHaveBeenCalled();
  });

  // SECURITY REGRESSION (Strix, high / CWE-362): the link is append-only even
  // WHILE the commit is active. A second bind with a DIFFERENT receipt must be
  // refused without issuing any UPDATE — otherwise two concurrent authorized
  // binds could leave an attacker-chosen receipt_id as the persisted record.
  it('refuses to overwrite an already-bound receipt while active, no mutation', async () => {
    const { db, updateSpy } = buildBindMockDb('active', { existingReceiptId: 'receipt_original' });
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      bindReceiptToCommit('epc_bind_active', 'receipt_attacker')
    ).rejects.toMatchObject({ code: 'RECEIPT_ALREADY_BOUND', status: 409 });
    expect(updateSpy).not.toHaveBeenCalled();
  });

  // Re-binding the SAME receipt is an idempotent retry (bind->fulfill may be
  // re-run after a fulfillment failure) and must succeed without re-mutating.
  it('idempotent: re-binding the same receipt to an active commit succeeds, no mutation', async () => {
    const { db, updateSpy } = buildBindMockDb('active', { existingReceiptId: 'receipt_xyz' });
    mockGetServiceClient.mockReturnValue(db);

    const result = await bindReceiptToCommit('epc_bind_retry', 'receipt_xyz');
    expect(result).toMatchObject({ success: true, receipt_id: 'receipt_xyz' });
    expect(updateSpy).not.toHaveBeenCalled();
  });

  // First-write-wins is enforced at the MUTATION: the UPDATE must carry the
  // `receipt_id IS NULL` compare-and-set predicate so the second of two
  // concurrent binds matches 0 rows at the database, not just in the pre-read.
  it('predicates the bind UPDATE on receipt_id IS NULL (first-write-wins CAS)', async () => {
    const { db, updateChain } = buildBindMockDb('active', { affectedRows: 1 });
    mockGetServiceClient.mockReturnValue(db);

    await bindReceiptToCommit('epc_bind_cas', 'receipt_xyz');
    expect(updateChain.is).toHaveBeenCalledWith('receipt_id', null);
    expect(updateChain.eq).toHaveBeenCalledWith('status', 'active');
  });

  // The precondition read can race with a concurrent fulfill/revoke. Even if the
  // status read still says 'active', the atomic `.eq('status','active')` UPDATE
  // matches 0 rows once the commit has transitioned — that must be rejected, not
  // silently reported as success.
  it('refuses to bind when the commit leaves active concurrently (0 rows updated)', async () => {
    const { db, updateSpy } = buildBindMockDb('active', { affectedRows: 0 });
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      bindReceiptToCommit('epc_race', 'receipt_race')
    ).rejects.toMatchObject({ code: 'INVALID_STATE_FOR_RECEIPT', status: 409 });

    // The UPDATE was attempted but matched nothing (the CAS predicate held).
    expect(updateSpy).toHaveBeenCalledTimes(1);
  });

  // A commit used to count as fulfilled with any text as its receipt.
  it('refuses a receipt that does not exist, and performs no mutation', async () => {
    const { db, updateSpy } = buildBindMockDb('active', { receipt: null });
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      bindReceiptToCommit('epc_bind', 'no-such-receipt')
    ).rejects.toMatchObject({ code: 'RECEIPT_NOT_FOUND', status: 404 });
    expect(updateSpy).not.toHaveBeenCalled();
  });

  it('refuses a receipt about another entity, and performs no mutation', async () => {
    const { db, updateSpy } = buildBindMockDb('active', { receipt: { entity_id: 'row-of-somebody-else' } });
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      bindReceiptToCommit('epc_bind', 'receipt_of_somebody_else')
    ).rejects.toMatchObject({ code: 'RECEIPT_ENTITY_MISMATCH', status: 409 });
    expect(updateSpy).not.toHaveBeenCalled();
  });

  it('accepts a receipt about the agent that acted under the delegation of the commit', async () => {
    const { db, updateSpy, chains } = buildBindMockDb('active', {
      delegationId: 'ep_dlg_1',
      delegation: { principal_id: 'entity-1', agent_entity_id: 'agent-1' },
      entities: [{ id: 'row-of-entity-1' }, { id: 'row-of-agent-1' }],
      receipt: { entity_id: 'row-of-agent-1' },
    });
    mockGetServiceClient.mockReturnValue(db);

    await expect(bindReceiptToCommit('epc_bind', 'receipt_about_the_agent')).resolves.toMatchObject({ success: true });
    expect(chains.delegations.eq).toHaveBeenCalledWith('delegation_id', 'ep_dlg_1');
    expect(chains.entities.in).toHaveBeenCalledWith('entity_id', ['entity-1', 'agent-1']);
    expect(updateSpy).toHaveBeenCalledWith({ receipt_id: 'receipt_about_the_agent' });
  });

  it('does not take the agent from a delegation of another principal', async () => {
    const { db, updateSpy, chains } = buildBindMockDb('active', {
      delegationId: 'ep_dlg_1',
      delegation: { principal_id: 'somebody-else', agent_entity_id: 'agent-1' },
      receipt: { entity_id: 'row-of-agent-1' },
    });
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      bindReceiptToCommit('epc_bind', 'receipt_about_the_agent')
    ).rejects.toMatchObject({ code: 'RECEIPT_ENTITY_MISMATCH' });
    expect(chains.entities.in).toHaveBeenCalledWith('entity_id', ['entity-1']);
    expect(updateSpy).not.toHaveBeenCalled();
  });

  // An entity could be named like the row of another one. Its commit must not
  // then pass for a commit of that other one.
  it('never reads the entity ID of a commit as a row ID', async () => {
    const rowOfSomebodyElse = '0b8f3c8e-5d1f-4e0a-9f5e-6a1f1c1f2d3e';
    const { db, updateSpy, chains } = buildBindMockDb('active', {
      commitEntity: rowOfSomebodyElse, entities: [{ id: 'row-of-the-namesake' }], receipt: { entity_id: rowOfSomebodyElse },
    });
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      bindReceiptToCommit('epc_bind', 'receipt_of_somebody_else')
    ).rejects.toMatchObject({ code: 'RECEIPT_ENTITY_MISMATCH' });
    expect(chains.entities.in).toHaveBeenCalledWith('entity_id', [rowOfSomebodyElse]);
    expect(updateSpy).not.toHaveBeenCalled();
  });

  // A lookup that fails says nothing about the receipt.
  it.each(['receipts', 'delegations', 'entities'])('binds nothing while the %s cannot be read', async (failing) => {
    const { db, updateSpy } = buildBindMockDb('active', { failing, delegationId: 'ep_dlg_1' });
    mockGetServiceClient.mockReturnValue(db);

    const error = await bindReceiptToCommit('epc_bind', 'receipt_xyz').catch((thrown) => thrown);
    expect(error).toMatchObject({ name: 'ProtocolWriteError', code: 'BIND_RECEIPT_FETCH_FAILED', status: 500 });
    expect(error.message).not.toContain('secret_table');
    expect(updateSpy).not.toHaveBeenCalled();
  });

  // The retry of a bind is checked like a first bind: a receipt that an earlier
  // version stored unchecked cannot be used to complete the commit.
  it('checks a receipt that is already bound before it reports success', async () => {
    const { db } = buildBindMockDb('active', { existingReceiptId: 'no-such-receipt', receipt: null });
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      bindReceiptToCommit('epc_bind', 'no-such-receipt')
    ).rejects.toMatchObject({ code: 'RECEIPT_NOT_FOUND', status: 404 });
  });

  it('revoked commit cannot accept receipt binding', async () => {
    const { db, updateSpy } = buildBindMockDb('revoked');
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      bindReceiptToCommit('epc_bind3', 'receipt_def')
    ).rejects.toThrow("Cannot bind receipt to commit in 'revoked' state");
    expect(updateSpy).not.toHaveBeenCalled();
  });

  it('expired commit cannot accept receipt binding', async () => {
    const { db, updateSpy } = buildBindMockDb('expired');
    mockGetServiceClient.mockReturnValue(db);

    await expect(
      bindReceiptToCommit('epc_bind4', 'receipt_ghi')
    ).rejects.toThrow("Cannot bind receipt to commit in 'expired' state");
    expect(updateSpy).not.toHaveBeenCalled();
  });
});

// ============================================================================
// 7. Internal helpers validation
// ============================================================================

describe('EP Commit internals', () => {
  beforeEach(() => {
    _resetForTesting();
  });

  it('newNonce produces 64 hex characters (32 bytes)', () => {
    const nonce = _internals.newNonce();
    expect(nonce).toMatch(/^[a-f0-9]{64}$/);
  });

  it('newCommitId produces epc_ prefixed IDs', () => {
    const id = _internals.newCommitId();
    expect(id).toMatch(/^epc_/);
  });

  it('buildCanonicalPayload sorts keys deterministically', () => {
    const payload1 = _internals.buildCanonicalPayload({ b: 2, a: 1, c: 3 });
    const payload2 = _internals.buildCanonicalPayload({ c: 3, a: 1, b: 2 });
    expect(payload1).toBe(payload2);
    expect(JSON.parse(payload1)).toEqual({ a: 1, b: 2, c: 3 });
  });

  it('buildCanonicalPayload refuses values a signature cannot bind', () => {
    expect(() => _internals.buildCanonicalPayload({ a: 1, b: undefined, c: 3 }))
      .toThrow(/CANONICALIZATION_ERROR/);
    expect(() => _internals.buildCanonicalPayload({ context: new Map([['authority', 'admin']]) }))
      .toThrow(/CANONICALIZATION_ERROR/);
    expect(() => _internals.buildCanonicalPayload({ context: 'visible', [Symbol('authority')]: 'admin' }))
      .toThrow(/CANONICALIZATION_ERROR/);
  });

  it('buildCanonicalPayload refuses accessors without invoking them', () => {
    let reads = 0;
    const value = Object.defineProperty({}, 'context', {
      enumerable: true,
      get() {
        reads += 1;
        return { authority: 'admin' };
      },
    });
    expect(() => _internals.buildCanonicalPayload(value)).toThrow(/CANONICALIZATION_ERROR/);
    expect(reads).toBe(0);
  });

  it('signPayload + verifySignature round-trip succeeds (Ed25519)', () => {
    const payload = JSON.stringify({ test: 'data' });
    const { signature, publicKeyBase64 } = _internals.signPayload(payload);
    const valid = _internals.verifySignature(payload, signature, publicKeyBase64);
    expect(valid).toBe(true);
  });

  it('verifySignature rejects tampered payload', () => {
    const payload = JSON.stringify({ test: 'data' });
    const { signature, publicKeyBase64 } = _internals.signPayload(payload);
    const tampered = JSON.stringify({ test: 'tampered' });
    const valid = _internals.verifySignature(tampered, signature, publicKeyBase64);
    expect(valid).toBe(false);
  });

  it('VALID_DECISIONS contains exactly allow, review, deny', () => {
    expect(_internals.VALID_DECISIONS).toEqual(new Set(['allow', 'review', 'deny']));
  });

  it('VALID_ACTIONS contains install, connect, delegate, transact', () => {
    expect(_internals.VALID_ACTIONS).toEqual(new Set(['install', 'connect', 'delegate', 'transact']));
  });

  it('TERMINAL_STATUSES contains fulfilled, revoked, expired', () => {
    expect(_internals.TERMINAL_STATUSES.has('fulfilled')).toBe(true);
    expect(_internals.TERMINAL_STATUSES.has('revoked')).toBe(true);
    expect(_internals.TERMINAL_STATUSES.has('expired')).toBe(true);
  });

  it('DEFAULT_EXPIRY_MS is 10 minutes', () => {
    expect(_internals.DEFAULT_EXPIRY_MS).toBe(10 * 60 * 1000);
  });
});
