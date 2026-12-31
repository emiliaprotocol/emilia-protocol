/**
 * Tests for lib/delegation.js
 *
 * Mocks @/lib/supabase so no real DB is needed.
 */

import { vi } from 'vitest';

// ---------------------------------------------------------------------------
// Supabase mock
// ---------------------------------------------------------------------------

const mockSupabase = {
  from: vi.fn(),
};

vi.mock('@/lib/supabase', () => ({
  getServiceClient: vi.fn(() => mockSupabase),
}));

import {
  EPError,
  createDelegation,
  verifyDelegation,
  revokeDelegation,
} from '@/lib/delegation.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeDelegationRecord(overrides = {}) {
  return {
    delegation_id: 'ep_dlg_abc123',
    principal_id: 'principal-1',
    agent_entity_id: 'agent-ent-1',
    scope: ['submit', 'read'],
    max_value_usd: null,
    expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString(), // 1hr from now
    constraints: null,
    status: 'active',
    created_at: new Date().toISOString(),
    ...overrides,
  };
}

/**
 * Build a chainable mock for supabase table queries.
 * Supports patterns: .from().select().eq().maybeSingle() and
 * .from().insert().select().single() and
 * .from().update().eq().eq().select().maybeSingle()
 */
function buildQueryChain(resolveValue) {
  const chain = {};
  const methods = ['select', 'eq', 'maybeSingle', 'single', 'insert', 'update'];
  const terminal = vi.fn().mockResolvedValue(resolveValue);

  for (const m of methods) {
    chain[m] = vi.fn(() => chain);
  }
  // Override the terminal calls
  chain.maybeSingle = terminal;
  chain.single = terminal;
  return chain;
}

describe('createDelegation, principal in the form of a row ID', () => {
  it('refuses it with a 400 before it reads or writes anything', async () => {
    mockSupabase.from.mockClear();
    await expect(createDelegation({
      principalId: '3F2504E0-4f89-11d3-9a0c-0305e82c3301',
      agentEntityId: 'agent-ent-1',
      scope: ['submit'],
    })).rejects.toMatchObject({
      status: 400,
      code: 'VALIDATION_ERROR',
      message: expect.stringContaining('has the form of a UUID'),
    });
    expect(mockSupabase.from).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// EPError
// ---------------------------------------------------------------------------

describe('EPError', () => {
  it('is an instance of Error', () => {
    const err = new EPError('test');
    expect(err).toBeInstanceOf(Error);
  });

  it('has name "EPError"', () => {
    expect(new EPError('oops').name).toBe('EPError');
  });

  it('defaults status to 500 and code to INTERNAL_ERROR', () => {
    const err = new EPError('fail');
    expect(err.status).toBe(500);
    expect(err.code).toBe('INTERNAL_ERROR');
  });

  it('accepts custom status and code', () => {
    const err = new EPError('not found', 404, 'NOT_FOUND');
    expect(err.status).toBe(404);
    expect(err.code).toBe('NOT_FOUND');
    expect(err.message).toBe('not found');
  });
});

// ---------------------------------------------------------------------------
// createDelegation
// ---------------------------------------------------------------------------

describe('createDelegation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('throws EPError 400 when principalId is missing', async () => {
    await expect(
      createDelegation({ principalId: '', agentEntityId: 'agent-1', scope: ['read'] })
    ).rejects.toThrow(EPError);
  });

  it('throws EPError 400 when agentEntityId is missing', async () => {
    await expect(
      createDelegation({ principalId: 'p-1', agentEntityId: '', scope: ['read'] })
    ).rejects.toThrow(EPError);
  });

  it('throws EPError 400 when scope is empty', async () => {
    await expect(
      createDelegation({ principalId: 'p-1', agentEntityId: 'agent-1', scope: [] })
    ).rejects.toThrow(EPError);
  });

  it('throws EPError 400 when scope is null', async () => {
    await expect(
      createDelegation({ principalId: 'p-1', agentEntityId: 'agent-1', scope: null })
    ).rejects.toThrow(EPError);
  });

  it('validation error has code VALIDATION_ERROR and status 400', async () => {
    try {
      await createDelegation({ principalId: null, agentEntityId: 'a', scope: ['r'] });
    } catch (err) {
      expect(err.code).toBe('VALIDATION_ERROR');
      expect(err.status).toBe(400);
    }
  });

  it('throws ENTITY_NOT_FOUND when agent entity does not exist', async () => {
    // Agent lookup returns null
    const chain = buildQueryChain({ data: null, error: null });
    mockSupabase.from = vi.fn(() => chain);

    await expect(
      createDelegation({ principalId: 'p-1', agentEntityId: 'ghost-agent', scope: ['read'] })
    ).rejects.toMatchObject({ code: 'ENTITY_NOT_FOUND', status: 404 });
  });

  it('throws DELEGATION_STORE_UNAVAILABLE when table is missing (42P01)', async () => {
    // First call (agent lookup) succeeds; second call (insert) fails with 42P01
    const agentChain = buildQueryChain({ data: { id: 1, entity_id: 'agent-1', display_name: 'Agent' }, error: null });
    const insertChain = buildQueryChain({ data: null, error: { code: '42P01', message: 'table not found' } });

    let callCount = 0;
    mockSupabase.from = vi.fn(() => {
      callCount++;
      return callCount === 1 ? agentChain : insertChain;
    });

    await expect(
      createDelegation({ principalId: 'p-1', agentEntityId: 'agent-1', scope: ['read'] })
    ).rejects.toMatchObject({ code: 'DELEGATION_STORE_UNAVAILABLE', status: 503 });
  });

  it('throws DB_ERROR on generic insert failure', async () => {
    const agentChain = buildQueryChain({ data: { id: 1, entity_id: 'agent-1', display_name: 'Agent' }, error: null });
    const insertChain = buildQueryChain({ data: null, error: { code: 'OTHER', message: 'something broke' } });

    let callCount = 0;
    mockSupabase.from = vi.fn(() => {
      callCount++;
      return callCount === 1 ? agentChain : insertChain;
    });

    await expect(
      createDelegation({ principalId: 'p-1', agentEntityId: 'agent-1', scope: ['read'] })
    ).rejects.toMatchObject({ code: 'DB_ERROR' });
  });

  it('returns the created delegation record on success', async () => {
    const record = makeDelegationRecord();
    const agentChain = buildQueryChain({ data: { id: 1, entity_id: 'agent-ent-1', display_name: 'Agent' }, error: null });
    const insertChain = buildQueryChain({ data: record, error: null });

    let callCount = 0;
    mockSupabase.from = vi.fn(() => {
      callCount++;
      return callCount === 1 ? agentChain : insertChain;
    });

    const result = await createDelegation({
      principalId: 'principal-1',
      agentEntityId: 'agent-ent-1',
      scope: ['submit', 'read'],
    });

    expect(result).toEqual(record);
  });

  // 0 is a limit of nothing. It was stored as no limit.
  it.each([0, 250.5])('stores a limit of %d as given', async (maxValueUsd) => {
    let payload;
    const insertFn = vi.fn((row) => {
      payload = row;
      return { select: () => ({ single: vi.fn().mockResolvedValue({ data: makeDelegationRecord(), error: null }) }) };
    });
    let calls = 0;
    mockSupabase.from = vi.fn(() => {
      calls += 1;
      if (calls === 1) return buildQueryChain({ data: { id: 1, entity_id: 'agent-ent-1' }, error: null });
      if (calls === 2) return { select: () => ({ eq: () => ({ eq: () => Promise.resolve({ data: [], error: null }) }) }) };
      return { insert: insertFn };
    });

    await createDelegation({ principalId: 'p-1', agentEntityId: 'agent-ent-1', scope: ['read'], maxValueUsd });

    expect(payload.max_value_usd).toBe(maxValueUsd);
  });

  it.each([-1, Number.NaN, Number.POSITIVE_INFINITY, '100', 'all of it', true])(
    'refuses %j as a limit before it reads or writes anything', async (maxValueUsd) => {
      mockSupabase.from = vi.fn();

      await expect(createDelegation({ principalId: 'p-1', agentEntityId: 'agent-ent-1', scope: ['read'], maxValueUsd }))
        .rejects.toMatchObject({ status: 400, code: 'VALIDATION_ERROR' });
      expect(mockSupabase.from).not.toHaveBeenCalled();
    });

  it('defaults expiry to roughly 24 hours when expiresAt is null', async () => {
    const record = makeDelegationRecord();
    const agentChain = buildQueryChain({ data: { id: 1, entity_id: 'agent-ent-1', display_name: 'Agent' }, error: null });

    // Capture the insert payload
    let capturedPayload;
    const insertFn = vi.fn((payload) => {
      capturedPayload = payload;
      return {
        select: vi.fn(() => ({ single: vi.fn().mockResolvedValue({ data: record, error: null }) })),
      };
    });

    let callCount = 0;
    mockSupabase.from = vi.fn(() => {
      callCount++;
      if (callCount === 1) return agentChain; // entities lookup
      // containment read: principal holds no delegations -> no escalation
      if (callCount === 2) return { select: () => ({ eq: () => ({ eq: () => Promise.resolve({ data: [], error: null }) }) }) };
      return { insert: insertFn }; // delegations insert
    });

    await createDelegation({
      principalId: 'p-1',
      agentEntityId: 'agent-ent-1',
      scope: ['read'],
      expiresAt: null,
    });

    // Check that an expiry was calculated
    expect(capturedPayload).toBeDefined();
    const expiry = new Date(capturedPayload.expires_at);
    const diff = expiry - Date.now();
    expect(diff).toBeGreaterThan(23 * 60 * 60 * 1000); // > 23 hrs
    expect(diff).toBeLessThan(25 * 60 * 60 * 1000); // < 25 hrs
  });

  // NASTY-2: a principal that holds a delegation cannot re-delegate more than it holds.
  it('rejects scope escalation beyond the principal\'s held authority', async () => {
    const agentChain = buildQueryChain({ data: { id: 1, entity_id: 'agent-ent-1' }, error: null });
    const future = new Date(Date.now() + 3600_000).toISOString();
    let callCount = 0;
    mockSupabase.from = vi.fn(() => {
      callCount++;
      if (callCount === 1) return agentChain; // entity exists
      // containment read: principal only holds 'read'
      return { select: () => ({ eq: () => ({ eq: () => Promise.resolve({ data: [{ scope: ['read'], status: 'active', expires_at: future }], error: null }) }) }) };
    });
    await expect(createDelegation({
      principalId: 'p-1', agentEntityId: 'agent-ent-1', scope: ['write'],
    })).rejects.toThrow(/exceeds the principal/i);
  });

  it('rejects a malformed scope token (double-dot)', async () => {
    const agentChain = buildQueryChain({ data: { id: 1, entity_id: 'agent-ent-1' }, error: null });
    mockSupabase.from = vi.fn(() => agentChain);
    await expect(createDelegation({
      principalId: 'p-1', agentEntityId: 'agent-ent-1', scope: ['finance..wire'],
    })).rejects.toThrow(/invalid scope/i);
  });
});

// ---------------------------------------------------------------------------
// verifyDelegation
// ---------------------------------------------------------------------------

describe('verifyDelegation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns not_found when table missing (42P01 error)', async () => {
    const chain = buildQueryChain({ data: null, error: { code: '42P01' } });
    mockSupabase.from = vi.fn(() => chain);

    const result = await verifyDelegation('ep_dlg_missing');
    expect(result.valid).toBe(false);
    expect(result.status).toBe('not_found');
  });

  it('a delegation whose principal ID has the form of a UUID is not valid', async () => {
    for (const principal_id of ['3f2b8c1e-9a4d-4e7b-a1c6-5d0f2e8b7a94', '3F2B8C1E-9A4D-4E7B-A1C6-5D0F2E8B7A94']) {
      const record = makeDelegationRecord({ principal_id });
      mockSupabase.from = vi.fn(() => buildQueryChain({ data: record, error: null }));

      const result = await verifyDelegation('ep_dlg_abc123', 'submit');
      expect(result.valid).toBe(false);
      expect(result.reason).toMatch(/UUID/);
    }
  });

  it('a principal ID that only contains a UUID is not affected', async () => {
    const record = makeDelegationRecord({ principal_id: 'org-3f2b8c1e-9a4d-4e7b-a1c6-5d0f2e8b7a94' });
    mockSupabase.from = vi.fn(() => buildQueryChain({ data: record, error: null }));

    expect((await verifyDelegation('ep_dlg_abc123', 'submit')).valid).toBe(true);
  });

  it('returns not_found when delegation does not exist', async () => {
    const chain = buildQueryChain({ data: null, error: null });
    mockSupabase.from = vi.fn(() => chain);

    const result = await verifyDelegation('ep_dlg_ghost');
    expect(result.valid).toBe(false);
    expect(result.status).toBe('not_found');
  });

  it('returns valid: false for a revoked delegation', async () => {
    const record = makeDelegationRecord({ status: 'revoked' });
    const chain = buildQueryChain({ data: record, error: null });
    mockSupabase.from = vi.fn(() => chain);

    const result = await verifyDelegation('ep_dlg_revoked');
    expect(result.valid).toBe(false);
    expect(result.reason).toMatch(/revoked/i);
  });

  it('returns valid: false and expired status for an expired delegation', async () => {
    const record = makeDelegationRecord({
      expires_at: new Date(Date.now() - 1000).toISOString(),
      status: 'active',
    });

    // Need to handle the update call on expiry
    const updateChain = {
      update: vi.fn(() => ({ eq: vi.fn(() => Promise.resolve({ data: null, error: null })) })),
    };
    const selectChain = buildQueryChain({ data: record, error: null });

    let callCount = 0;
    mockSupabase.from = vi.fn(() => {
      callCount++;
      return callCount === 1 ? selectChain : updateChain;
    });

    const result = await verifyDelegation('ep_dlg_expired');
    expect(result.valid).toBe(false);
    expect(result.status).toBe('expired');
  });

  it('returns valid: true for an active, non-expired delegation', async () => {
    const record = makeDelegationRecord();
    const chain = buildQueryChain({ data: record, error: null });
    mockSupabase.from = vi.fn(() => chain);

    const result = await verifyDelegation('ep_dlg_abc123');
    expect(result.valid).toBe(true);
  });

  it('checks action_permitted when actionType is provided and in scope', async () => {
    const record = makeDelegationRecord({ scope: ['submit', 'read'] });
    const chain = buildQueryChain({ data: record, error: null });
    mockSupabase.from = vi.fn(() => chain);

    const result = await verifyDelegation('ep_dlg_abc123', 'submit');
    expect(result.action_permitted).toBe(true);
    expect(result.action_type).toBe('submit');
  });

  it('marks action_permitted false for an action not in scope', async () => {
    const record = makeDelegationRecord({ scope: ['read'] });
    const chain = buildQueryChain({ data: record, error: null });
    mockSupabase.from = vi.fn(() => chain);

    const result = await verifyDelegation('ep_dlg_abc123', 'delete');
    expect(result.valid).toBe(true);
    expect(result.action_permitted).toBe(false);
    expect(result.reason).toMatch(/delete/);
  });

  it('wildcard scope "*" permits any action', async () => {
    const record = makeDelegationRecord({ scope: ['*'] });
    const chain = buildQueryChain({ data: record, error: null });
    mockSupabase.from = vi.fn(() => chain);

    const result = await verifyDelegation('ep_dlg_abc123', 'anything');
    expect(result.action_permitted).toBe(true);
  });

  it('does not set action_permitted when actionType is null', async () => {
    const record = makeDelegationRecord();
    const chain = buildQueryChain({ data: record, error: null });
    mockSupabase.from = vi.fn(() => chain);

    const result = await verifyDelegation('ep_dlg_abc123', null);
    expect(result.action_permitted).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// revokeDelegation
// ---------------------------------------------------------------------------

describe('revokeDelegation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('resolves successfully when revocation matches', async () => {
    const record = makeDelegationRecord({ status: 'revoked' });
    const chain = {
      update: vi.fn(() => ({
        eq: vi.fn(() => ({
          eq: vi.fn(() => ({
            select: vi.fn(() => ({
              maybeSingle: vi.fn().mockResolvedValue({ data: record, error: null }),
            })),
          })),
        })),
      })),
    };
    mockSupabase.from = vi.fn(() => chain);

    await expect(revokeDelegation('ep_dlg_abc123', 'principal-1')).resolves.toBeUndefined();
  });

  it('throws NOT_FOUND when no matching delegation+principal row', async () => {
    const chain = {
      update: vi.fn(() => ({
        eq: vi.fn(() => ({
          eq: vi.fn(() => ({
            select: vi.fn(() => ({
              maybeSingle: vi.fn().mockResolvedValue({ data: null, error: null }),
            })),
          })),
        })),
      })),
    };
    mockSupabase.from = vi.fn(() => chain);

    await expect(
      revokeDelegation('ep_dlg_ghost', 'wrong-principal')
    ).rejects.toMatchObject({ code: 'NOT_FOUND', status: 404 });
  });

  it('throws DB_ERROR on supabase error during revocation', async () => {
    const chain = {
      update: vi.fn(() => ({
        eq: vi.fn(() => ({
          eq: vi.fn(() => ({
            select: vi.fn(() => ({
              maybeSingle: vi.fn().mockResolvedValue({ data: null, error: { message: 'timeout' } }),
            })),
          })),
        })),
      })),
    };
    mockSupabase.from = vi.fn(() => chain);

    await expect(
      revokeDelegation('ep_dlg_abc123', 'p-1')
    ).rejects.toMatchObject({ code: 'DB_ERROR' });
  });
});
