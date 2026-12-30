// SPDX-License-Identifier: Apache-2.0

import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  authenticateRequest: vi.fn(),
  canonicalEvaluate: vi.fn(),
  verifyDelegation: vi.fn(),
  getGuardedClient: vi.fn(),
  protocolWrite: vi.fn(),
  authorizeHandshakeVerify: vi.fn(),
  consumeHandshake: vi.fn(),
  isHandshakeConsumed: vi.fn(),
}));

vi.mock('@/lib/supabase', () => ({
  authenticateRequest: mocks.authenticateRequest,
  authEntityId: (auth: any) => auth?.entity?.entity_id || auth?.entity?.id || auth?.entity || '',
}));

vi.mock('@/lib/canonical-evaluator', () => ({
  canonicalEvaluate: mocks.canonicalEvaluate,
}));

vi.mock('@/lib/delegation', () => ({
  verifyDelegation: mocks.verifyDelegation,
}));

vi.mock('@/lib/write-guard', () => ({
  getGuardedClient: mocks.getGuardedClient,
}));

vi.mock('@/lib/protocol-write', () => ({
  protocolWrite: mocks.protocolWrite,
  COMMAND_TYPES: { ISSUE_COMMIT: 'issue_commit' },
}));

vi.mock('@/lib/handshake-auth', () => ({
  authorizeHandshakeVerify: mocks.authorizeHandshakeVerify,
}));

vi.mock('@/lib/handshake/consume', () => ({
  consumeHandshake: mocks.consumeHandshake,
  isHandshakeConsumed: mocks.isHandshakeConsumed,
}));

vi.mock('@/lib/logger.js', () => ({
  logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const { POST } = await import('../app/api/trust/gate/route.ts');

function request(body: any): Request {
  return new Request('https://www.emiliaprotocol.ai/api/trust/gate', {
    method: 'POST',
    headers: {
      authorization: 'Bearer ep_live_test',
      'content-type': 'application/json',
    },
    body: JSON.stringify(body),
  });
}

function readClient({ handshake = null, binding = null, responder = 'merchant-1' }: any = {}): any {
  return {
    from(table: string) {
      const asked: Record<string, unknown> = {};
      return {
        select() { return this; },
        eq(column: string, value: unknown) { asked[column] = value; return this; },
        limit() { return this; },
        async maybeSingle() {
          if (table === 'handshakes') return { data: handshake, error: null };
          if (table === 'handshake_bindings') return { data: binding, error: null };
          if (table !== 'handshake_parties') throw new Error(`unexpected read of ${table}`);
          const found = asked.party_role === 'responder' && asked.entity_ref === responder;
          return { data: found ? { id: 'party-2' } : null, error: null };
        },
      };
    },
  };
}

const verifiedHandshake = {
  handshake_id: '11111111-1111-4111-8111-111111111111',
  status: 'verified',
  action_type: 'transact',
  resource_ref: null,
  action_hash: null,
  policy_hash: 'policy-hash',
};

// As the database leaves it: verify_handshake_writes sets consumed_at on every
// binding that it accepts, before anything has used the handshake.
const acceptedBinding = {
  binding_hash: 'binding-hash',
  consumed_at: '2026-01-01T00:00:00.000Z',
  consumed_for: `handshake_verified:${verifiedHandshake.handshake_id}`,
  initiator_entity_ref: 'caller-1',
  expires_at: '2099-01-01T00:00:00.000Z',
};

beforeEach(() => {
  vi.clearAllMocks();
  mocks.authenticateRequest.mockResolvedValue({ entity: { entity_id: 'caller-1' } });
  mocks.canonicalEvaluate.mockResolvedValue({
    entity_id: 'agent-1',
    display_name: 'Agent One',
    effectiveEvidence: 80,
    confidence: 'confident',
    profile: { behavioral: { dispute_rate: 0 } },
    establishment: { established: true },
  });
  mocks.verifyDelegation.mockResolvedValue({
    valid: true,
    action_permitted: true,
    agent_entity_id: 'caller-1',
    principal_id: 'agent-1',
  });
  mocks.authorizeHandshakeVerify.mockResolvedValue(undefined);
  mocks.consumeHandshake.mockResolvedValue({ id: 'consumption-1' });
  mocks.isHandshakeConsumed.mockResolvedValue(false);
  mocks.getGuardedClient.mockReturnValue(readClient());
  mocks.protocolWrite.mockResolvedValue({
    commit_id: 'epc_gate_allow',
    decision: 'allow',
  });
});

describe('POST /api/trust/gate security boundary', () => {
  it.each([
    {
      name: 'delegation agent is not the authenticated caller',
      delegation: {
        valid: true,
        action_permitted: true,
        agent_entity_id: 'different-agent',
        principal_id: 'target-entity',
      },
    },
    {
      name: 'delegation principal is not the requested entity',
      delegation: {
        valid: true,
        action_permitted: true,
        agent_entity_id: 'caller-1',
        principal_id: 'different-principal',
      },
    },
  ])('STRIX-21: refuses cross-entity allow-commit issuance when $name', async ({ delegation }) => {
    mocks.verifyDelegation.mockResolvedValue(delegation);

    const response = await POST(request({
      entity_id: 'target-entity',
      action: 'transact',
      delegation_id: 'delegation-for-someone-else',
    }));
    const body = await response.json();

    expect(body.decision).toBe('deny');
    expect(body.commit_ref).toBeUndefined();
    expect(body.reasons.join(' ')).toMatch(/delegation principal\/agent does not match/i);
    expect(mocks.protocolWrite).not.toHaveBeenCalled();
  });

  const limited = {
    valid: true, action_permitted: true, agent_entity_id: 'caller-1', principal_id: 'agent-1', max_value_usd: 1000,
  };

  it.each([
    ['above the limit of the delegation', 1500, /exceeds the delegation limit of 1000 USD/],
    ['without a value under a limited delegation', undefined, /states no value/],
  ])('denies a delegated action %s, and issues nothing', async (_, value_usd, reason) => {
    mocks.verifyDelegation.mockResolvedValue(limited);

    const response = await POST(request({ entity_id: 'agent-1', action: 'transact', delegation_id: 'ep_dlg_1', value_usd }));
    const body = await response.json();

    expect(body.decision).toBe('deny');
    expect(body.delegation_verified).toBe(false);
    expect(body.reasons.join(' ')).toMatch(reason);
    expect(mocks.protocolWrite).not.toHaveBeenCalled();
  });

  it('allows a delegated action within the limit, and puts its value on the commit', async () => {
    mocks.verifyDelegation.mockResolvedValue(limited);

    const response = await POST(request({ entity_id: 'agent-1', action: 'transact', delegation_id: 'ep_dlg_1', value_usd: 1000 }));

    expect((await response.json()).decision).toBe('allow');
    expect(mocks.protocolWrite.mock.calls[0][0].input).toMatchObject({ delegation_id: 'ep_dlg_1', max_value_usd: 1000 });
  });

  it('refuses when commit issuance fails instead of returning an unbacked allow', async () => {
    mocks.protocolWrite.mockRejectedValue(new Error('database unavailable'));

    const response = await POST(request({ entity_id: 'caller-1', action: 'transact' }));
    const body = await response.json();

    expect(body.decision).toBe('deny');
    expect(body.commit_ref).toBeUndefined();
    expect(body.reasons.join(' ')).toMatch(/pre-authorization could not be issued/i);
  });

  it('refuses unknown policy labels instead of silently using standard', async () => {
    const response = await POST(request({
      entity_id: 'caller-1',
      action: 'transact',
      policy: 'looks-strict-but-is-not',
    }));

    expect(response.status).toBe(400);
    expect(mocks.canonicalEvaluate).not.toHaveBeenCalled();
    expect(mocks.protocolWrite).not.toHaveBeenCalled();
  });

  it.each([
    [null, 'entity_id and action are required'],
    [{ entity_id: 'caller-1', action: 'transact', value_usd: '500' }, 'value_usd must be a finite non-negative number'],
  ])('answers %j with 400 and names the mistake', async (body, detail) => {
    const response = await POST(request(body));

    expect(response.status).toBe(400);
    expect((await response.json()).detail).toBe(detail);
    expect(mocks.protocolWrite).not.toHaveBeenCalled();
  });

  it('binds the gate commit to every material action field', async () => {
    const response = await POST(request({
      entity_id: 'agent-1',
      action: 'transact',
      principal_id: 'human-1',
      counterparty_entity_id: 'merchant-1',
      delegation_id: 'delegation-1',
      scope: { currency: 'USD', purpose: 'invoice-42' },
      value_usd: 250,
      context: { region: 'us' },
      policy: 'strict',
    }));

    expect(response.status).toBe(200);
    expect(mocks.protocolWrite).toHaveBeenCalledWith(expect.objectContaining({
      input: expect.objectContaining({
        scope: expect.objectContaining({
          gate_binding_version: 'EP-GATE-COMMIT-BINDING-v1',
          gate_binding_hash: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
        }),
      }),
    }));
  });

  it('refuses when the issued commit is not an allow decision', async () => {
    mocks.protocolWrite.mockResolvedValue({
      commit_id: 'epc_gate_review',
      decision: 'review',
    });

    const response = await POST(request({ entity_id: 'caller-1', action: 'transact' }));
    const body = await response.json();

    expect(body.decision).toBe('deny');
    expect(body.commit_ref).toBeUndefined();
    expect(body.reasons.join(' ')).toMatch(/did not authorize/i);
  });

  it('authorizes the caller against a supplied handshake before using it', async () => {
    mocks.getGuardedClient.mockReturnValue(readClient({
      handshake: verifiedHandshake,
      binding: acceptedBinding,
    }));
    mocks.authorizeHandshakeVerify.mockRejectedValue(new Error('not a verifier'));

    const response = await POST(request({
      entity_id: 'caller-1',
      action: 'transact',
      handshake_id: verifiedHandshake.handshake_id,
    }));
    const body = await response.json();

    expect(mocks.authorizeHandshakeVerify).toHaveBeenCalledWith(
      expect.anything(),
      'caller-1',
      verifiedHandshake.handshake_id,
    );
    expect(body.decision).toBe('deny');
    expect(mocks.consumeHandshake).not.toHaveBeenCalled();
    expect(mocks.protocolWrite).not.toHaveBeenCalled();
  });

  it('refuses a verified handshake that has no binding record', async () => {
    mocks.getGuardedClient.mockReturnValue(readClient({
      handshake: verifiedHandshake,
      binding: null,
    }));

    const response = await POST(request({
      entity_id: 'caller-1',
      action: 'transact',
      handshake_id: verifiedHandshake.handshake_id,
    }));
    const body = await response.json();

    expect(body.decision).toBe('deny');
    expect(body.reasons.join(' ')).toMatch(/binding not found/i);
    expect(mocks.protocolWrite).not.toHaveBeenCalled();
  });

  it('atomically consumes a handshake before minting its gate commit', async () => {
    mocks.getGuardedClient.mockReturnValue(readClient({
      handshake: verifiedHandshake,
      binding: acceptedBinding,
    }));

    const response = await POST(request({
      entity_id: 'caller-1',
      action: 'transact',
      handshake_id: verifiedHandshake.handshake_id,
    }));
    const body = await response.json();

    expect(body.decision).toBe('allow');
    expect(body.commit_ref).toBe('epc_gate_allow');
    expect(mocks.consumeHandshake).toHaveBeenCalledWith(expect.objectContaining({
      handshake_id: verifiedHandshake.handshake_id,
      binding_hash: acceptedBinding.binding_hash,
      consumed_by_type: 'trust_gate',
      actor: { entity_id: 'caller-1' },
    }));
    expect(mocks.consumeHandshake.mock.invocationCallOrder[0])
      .toBeLessThan(mocks.protocolWrite.mock.invocationCallOrder[0]);
  });

  it('allows only one concurrent request to mint from a one-time handshake', async () => {
    mocks.getGuardedClient.mockImplementation(() => readClient({
      handshake: verifiedHandshake,
      binding: acceptedBinding,
    }));
    mocks.consumeHandshake
      .mockResolvedValueOnce({ id: 'consumption-1' })
      .mockRejectedValueOnce(new Error('ALREADY_CONSUMED'));

    const makeRequest = () => POST(request({
      entity_id: 'caller-1',
      action: 'transact',
      handshake_id: verifiedHandshake.handshake_id,
    }));
    const responses = await Promise.all([makeRequest(), makeRequest()]);
    const bodies = await Promise.all(responses.map((response) => response.json()));

    expect(bodies.map((body) => body.decision).sort()).toEqual(['allow', 'deny']);
    expect(mocks.protocolWrite).toHaveBeenCalledTimes(1);
  });

  it('allows the counterparty that the handshake has checked', async () => {
    mocks.getGuardedClient.mockReturnValue(readClient({
      handshake: verifiedHandshake,
      binding: acceptedBinding,
    }));

    const response = await POST(request({
      entity_id: 'caller-1',
      counterparty_entity_id: 'merchant-1',
      action: 'transact',
      handshake_id: verifiedHandshake.handshake_id,
    }));

    expect(await response.json()).toMatchObject({ decision: 'allow', handshake_verified: true });
  });

  it.each([
    {
      name: 'has been used',
      reason: 'Handshake binding already consumed',
      arrange: () => mocks.isHandshakeConsumed.mockResolvedValue(true),
    },
    {
      name: 'may have been used, because the lookup fails',
      reason: 'Could not verify handshake',
      arrange: () => mocks.isHandshakeConsumed.mockRejectedValue(new Error('database unavailable')),
    },
    {
      name: 'was initiated by the other side',
      reason: 'Handshake was initiated by another entity',
      binding: { initiator_entity_ref: 'merchant-1' },
    },
    {
      name: 'names no initiator',
      reason: 'Handshake was initiated by another entity',
      binding: { initiator_entity_ref: null },
    },
    {
      name: 'has expired since it was accepted',
      reason: 'Handshake binding expired',
      binding: { expires_at: '2026-01-01T00:10:00.000Z' },
    },
    {
      name: 'was revoked after it was accepted',
      reason: "Handshake status is 'revoked', expected 'verified'",
      handshake: { status: 'revoked' },
    },
    {
      name: 'checked somebody else than the counterparty',
      reason: 'Handshake does not include the counterparty',
      body: { counterparty_entity_id: 'merchant-2' },
    },
  ])('refuses an accepted handshake that $name', async ({ reason, arrange, handshake, binding, body }: any) => {
    mocks.getGuardedClient.mockReturnValue(readClient({
      handshake: { ...verifiedHandshake, ...handshake },
      binding: { ...acceptedBinding, ...binding },
    }));
    arrange?.();

    const response = await POST(request({
      entity_id: 'caller-1',
      action: 'transact',
      handshake_id: verifiedHandshake.handshake_id,
      ...body,
    }));

    expect(await response.json()).toMatchObject({
      decision: 'deny', reasons: [reason], handshake_verified: false,
    });
    expect(mocks.consumeHandshake).not.toHaveBeenCalled();
    expect(mocks.protocolWrite).not.toHaveBeenCalled();
  });

  it('refuses when the use of the handshake cannot be recorded', async () => {
    mocks.getGuardedClient.mockReturnValue(readClient({
      handshake: verifiedHandshake,
      binding: acceptedBinding,
    }));
    mocks.consumeHandshake.mockRejectedValue(new Error('database unavailable'));

    const response = await POST(request({
      entity_id: 'caller-1',
      action: 'transact',
      handshake_id: verifiedHandshake.handshake_id,
    }));
    const answer = await response.json();

    expect(answer.decision).toBe('deny');
    expect(answer.commit_ref).toBeUndefined();
    expect(mocks.protocolWrite).not.toHaveBeenCalled();
  });
});
