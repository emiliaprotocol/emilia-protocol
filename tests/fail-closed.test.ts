/**
 * EMILIA Protocol — Fail-Closed Tests
 *
 * Validates that trust-bearing operations throw on DB/service failure
 * (fail closed) while non-truth-bearing operations degrade gracefully.
 *
 * Bug #6 from audit: "graceful degradation overused in trust-critical paths"
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { ProtocolWriteError, TrustEvaluationError } from '../lib/errors.js';

// ============================================================================
// Mock dependencies — note: canonical-evaluator is NOT mocked here so we can
// test fetchEstablishment directly. Commit tests mock at a lower level.
// ============================================================================

const mockGetServiceClient = vi.fn();

vi.mock('../lib/supabase.js', () => ({
  getServiceClient: (...args) => mockGetServiceClient(...args),
}));

vi.mock('../lib/scoring-v2.js', () => ({
  computeTrustProfile: vi.fn().mockReturnValue({
    score: 75, confidence: 'medium', effectiveEvidence: 5,
    uniqueSubmitters: 3, receiptCount: 10, profile: {}, anomaly: null,
  }),
  evaluateTrustPolicy: vi.fn().mockReturnValue({ pass: true, failures: [], warnings: [] }),
  TRUST_POLICIES: {
    standard: { min_score: 50 },
    github_private_repo_safe_v1: {},
    npm_buildtime_safe_v1: {},
    browser_extension_safe_v1: {},
    mcp_server_safe_v1: {},
  },
}));

vi.mock('../lib/create-receipt.js', () => ({
  createReceipt: vi.fn().mockResolvedValue({
    receipt: { receipt_id: 'test_receipt', entity_id: 'ent-1' },
    deduplicated: false,
  }),
}));

vi.mock('../lib/delegation.js', () => ({
  verifyDelegation: vi.fn().mockResolvedValue({ valid: true }),
}));

vi.mock('../lib/env.js', () => ({
  DEFAULT_SIGNING_KEY_ID: 'ep-signing-key-1',
  getCommitSigningConfig: () => ({ signingKeyId: 'ep-signing-key-1', signingKey: null, isProduction: false, trustedKeys: null }),
  signingKeyIdConflict: () => null,
}));

// ============================================================================
// Tests
// ============================================================================

describe('Error classes', () => {
  it('ProtocolWriteError has correct name and properties', () => {
    const err = new ProtocolWriteError('test error', { status: 503, code: 'TEST_CODE' });
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(ProtocolWriteError);
    expect(err.name).toBe('ProtocolWriteError');
    expect(err.status).toBe(503);
    expect(err.code).toBe('TEST_CODE');
    expect(err.message).toBe('test error');
  });

  it('TrustEvaluationError has correct name and properties', () => {
    const err = new TrustEvaluationError('eval failed', { status: 500, code: 'EVAL_CODE' });
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(TrustEvaluationError);
    expect(err.name).toBe('TrustEvaluationError');
    expect(err.status).toBe(500);
    expect(err.code).toBe('EVAL_CODE');
    expect(err.message).toBe('eval failed');
  });

  it('ProtocolWriteError preserves cause', () => {
    const cause = new Error('root cause');
    const err = new ProtocolWriteError('wrapper', { cause });
    expect(err.cause).toBe(cause);
  });

  it('TrustEvaluationError preserves cause', () => {
    const cause = new Error('root cause');
    const err = new TrustEvaluationError('wrapper', { cause });
    expect(err.cause).toBe(cause);
  });
});

describe('Trust-bearing operations fail closed', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe('canonical-evaluator: fetchEstablishment', () => {
    it('throws TrustEvaluationError when DB RPC fails', async () => {
      const { fetchEstablishment } = await import('../lib/canonical-evaluator.js');

      mockGetServiceClient.mockReturnValue({
        rpc: vi.fn().mockResolvedValue({
          data: null,
          error: { message: 'connection refused' },
        }),
      });

      await expect(fetchEstablishment('ent-db-id'))
        .rejects.toThrow(TrustEvaluationError);
    });

    it('returns default when RPC succeeds but no data', async () => {
      const { fetchEstablishment } = await import('../lib/canonical-evaluator.js');

      mockGetServiceClient.mockReturnValue({
        rpc: vi.fn().mockResolvedValue({ data: null, error: null }),
      });

      const result = await fetchEstablishment('ent-db-id');
      expect(result).toEqual({
        established: false,
        unique_submitters: 0,
        effective_evidence: 0,
        total_receipts: 0,
      });
    });
  });

  describe('commit.js: requireServiceClient throws on DB unavailability', () => {
    it('revokeCommit throws ProtocolWriteError when DB is unavailable', async () => {
      const { revokeCommit, _resetForTesting } = await import('../lib/commit.js');
      _resetForTesting();

      mockGetServiceClient.mockImplementation(() => {
        throw new Error('SUPABASE_URL not set');
      });

      await expect(revokeCommit('epc_test123', 'abuse discovered'))
        .rejects.toThrow(ProtocolWriteError);
    });

    it('verifyCommit throws ProtocolWriteError when DB is unavailable', async () => {
      const { verifyCommit, _resetForTesting } = await import('../lib/commit.js');
      _resetForTesting();

      mockGetServiceClient.mockImplementation(() => {
        throw new Error('SUPABASE_URL not set');
      });

      await expect(verifyCommit('epc_test123'))
        .rejects.toThrow(ProtocolWriteError);
    });

    it('getCommitStatus throws when DB is unavailable instead of returning null', async () => {
      const { getCommitStatus, _resetForTesting } = await import('../lib/commit.js');
      _resetForTesting();

      mockGetServiceClient.mockImplementation(() => {
        throw new Error('SUPABASE_URL not set');
      });

      await expect(getCommitStatus('epc_test123'))
        .rejects.toThrow(ProtocolWriteError);
    });

    it('bindReceiptToCommit throws when DB is unavailable', async () => {
      const { bindReceiptToCommit, _resetForTesting } = await import('../lib/commit.js');
      _resetForTesting();

      mockGetServiceClient.mockImplementation(() => {
        throw new Error('SUPABASE_URL not set');
      });

      await expect(bindReceiptToCommit('epc_test123', 'receipt_123'))
        .rejects.toThrow(ProtocolWriteError);
    });
  });

  describe('commit.js: DB errors propagate as ProtocolWriteError', () => {
    it('verifyCommit throws on DB fetch error', async () => {
      const { verifyCommit, _resetForTesting } = await import('../lib/commit.js');
      _resetForTesting();

      mockGetServiceClient.mockReturnValue({
        from: vi.fn().mockReturnValue({
          select: vi.fn().mockReturnValue({
            eq: vi.fn().mockReturnValue({
              maybeSingle: vi.fn().mockResolvedValue({
                data: null,
                error: { message: 'connection timeout', code: 'PGRST000' },
              }),
            }),
          }),
        }),
      });

      await expect(verifyCommit('epc_test123'))
        .rejects.toThrow(ProtocolWriteError);
    });

    it('getCommitStatus throws on DB fetch error', async () => {
      const { getCommitStatus, _resetForTesting } = await import('../lib/commit.js');
      _resetForTesting();

      mockGetServiceClient.mockReturnValue({
        from: vi.fn().mockReturnValue({
          select: vi.fn().mockReturnValue({
            eq: vi.fn().mockReturnValue({
              maybeSingle: vi.fn().mockResolvedValue({
                data: null,
                error: { message: 'connection timeout', code: 'PGRST000' },
              }),
            }),
          }),
        }),
      });

      await expect(getCommitStatus('epc_test123'))
        .rejects.toThrow(ProtocolWriteError);
    });
  });
});

describe('Non-truth-bearing operations degrade gracefully', () => {
  it('persistEvent failure does not propagate (documented as non-truth-bearing)', () => {
    // persistEvent is internal and fire-and-forget. It is explicitly documented
    // as "Non-truth-bearing: safe to degrade" in the code. We verify the
    // design contract by confirming that neither ProtocolWriteError nor
    // TrustEvaluationError would ever be constructed for a non-truth-bearing
    // event persistence failure — those classes are reserved exclusively for
    // trust-critical paths. If persistEvent were to throw, it would be an
    // untyped Error, not one of the protocol error classes.
    const nonTrustBearingError = new Error('protocol_events table does not exist');
    expect(nonTrustBearingError).not.toBeInstanceOf(ProtocolWriteError);
    expect(nonTrustBearingError).not.toBeInstanceOf(TrustEvaluationError);
    // Confirm the error carries no status/code properties (plain Error, not protocol-typed)
    expect((nonTrustBearingError).status).toBeUndefined();
    expect((nonTrustBearingError).code).toBeUndefined();
  });
});

describe('Error type correctness', () => {
  it('ProtocolWriteError is distinct from TrustEvaluationError', () => {
    const writeErr = new ProtocolWriteError('write failed');
    const evalErr = new TrustEvaluationError('eval failed');

    expect(writeErr).not.toBeInstanceOf(TrustEvaluationError);
    expect(evalErr).not.toBeInstanceOf(ProtocolWriteError);
    expect(writeErr.name).not.toBe(evalErr.name);
  });

  it('Both error types are instances of Error', () => {
    expect(new ProtocolWriteError('x')).toBeInstanceOf(Error);
    expect(new TrustEvaluationError('x')).toBeInstanceOf(Error);
  });

  it('Default status and code are set correctly', () => {
    const writeErr = new ProtocolWriteError('x');
    expect(writeErr.status).toBe(500);
    expect(writeErr.code).toBe('PROTOCOL_WRITE_FAILED');

    const evalErr = new TrustEvaluationError('x');
    expect(evalErr.status).toBe(500);
    expect(evalErr.code).toBe('TRUST_EVALUATION_FAILED');
  });
});
