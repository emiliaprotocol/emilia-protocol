// ============================================================================
// EMILIA Protocol TypeScript SDK — Unit Tests
// ============================================================================
// All tests use `fetchImpl` injection so no global fetch patching is needed
// for the happy-path suite.  The AbortController / timeout test uses
// vi.stubGlobal because the client falls back to the global fetch when no
// fetchImpl is provided.
// ============================================================================

import { afterEach, describe, it, expect, vi, beforeEach, type MockedFunction } from 'vitest';
import { EPClient } from '../src/client.js';
import {
  ActionNotExecuted,
  EPError,
  type GuardActionType,
  type GuardQuorumPolicy,
} from '../src/types.js';
import * as publicSdk from '../src/index.js';
import { startProductionHosts } from '../../../tests/helpers/production-hosts.mjs';

// ---------------------------------------------------------------------------
// Helper – build a mock fetch that resolves with the given payload / status
// ---------------------------------------------------------------------------

type MockFetch = MockedFunction<typeof fetch>;

function makeFetch(payload: unknown, status = 200): MockFetch {
  const mockFn = vi.fn().mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    json: () => Promise.resolve(payload),
  } as unknown as Response);
  return mockFn as MockFetch;
}

// Convenience: create an EPClient with a mock fetch already wired in
function makeClient(payload: unknown, status = 200, extraOpts: Record<string, unknown> = {}) {
  const mockFetch = makeFetch(payload, status);
  const client = new EPClient({
    apiKey: 'ep_live_test_key',
    fetchImpl: mockFetch as unknown as typeof fetch,
    ...extraOpts,
  });
  return { client, mockFetch };
}

function makeSequenceFetch(responses: Array<{ payload: unknown; status?: number }>): MockFetch {
  const mockFn = vi.fn();
  for (const r of responses) {
    const status = r.status ?? 200;
    mockFn.mockResolvedValueOnce({
      ok: status >= 200 && status < 300,
      status,
      json: () => Promise.resolve(r.payload),
    } as unknown as Response);
  }
  return mockFn as MockFetch;
}

const TRUST_RECEIPT = {
  receipt_id: 'tr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  decision: 'allow',
  observed_decision: null,
  policy_id: 'policy_default_large_payment_release',
  policy_hash: 'sha256:policy',
  action_hash: 'sha256:action',
  before_state_hash: null,
  after_state_hash: 'sha256:after',
  nonce: 'nonce_123',
  expires_at: '2999-01-01T00:00:00.000Z',
  signoff_required: false,
  signoff_request_id: null,
  risk_flags: [],
  receipt_status: 'issued',
  enforcement_mode: 'enforce',
  reasons: [],
  canonical_action: {
    action_type: 'large_payment_release',
    target_resource_id: 'payment_123',
  },
};

const POLICY_ROLLOUT_ACTION: GuardActionType = 'policy_rollout';
const ORDERED_QUORUM: GuardQuorumPolicy = {
  mode: 'ordered',
  required: 2,
  approvers: [
    { role: 'controller', approver: 'ap_controller' },
    { role: 'treasurer', approver: 'ap_treasurer' },
  ],
};

// ---------------------------------------------------------------------------
// 1. Constructor
// ---------------------------------------------------------------------------

describe('EPClient constructor', () => {
  it('exports the tested client and error from the package entry point', () => {
    expect(publicSdk.EPClient).toBe(EPClient);
    expect(publicSdk.EPError).toBe(EPError);
  });

  it('uses the DEFAULT base URL when none is supplied', () => {
    const { client, mockFetch } = makeClient({ entity_id: 'x', display_name: 'X', entity_type: 'agent', current_confidence: 'confident', historical_establishment: true, effective_evidence_current: 1, effective_evidence_historical: 1, compat_score: 80 });
    client.trustProfile('x');
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toMatch(/^https:\/\/www\.emiliaprotocol\.ai\//);
  });

  it('delivers requests and the API key to the live host with default settings', async () => {
    vi.stubEnv('EP_BASE_URL', undefined);
    const hosts = await startProductionHosts({ decision: 'allow' });
    try {
      const client = new EPClient({ apiKey: 'ep_live_test_key', fetchImpl: hosts.fetch });
      await client.trustProfile('merchant-xyz');
      await client.trustGate({ entityId: 'agent-v2', action: 'execute_payment' });
      // Node's fetch follows a redirect to another host without Authorization.
      expect(hosts.received.map(({ method, path, headers }) => [method, path, headers.authorization])).toEqual([
        ['GET', '/api/trust/profile/merchant-xyz', 'Bearer ep_live_test_key'],
        ['POST', '/api/trust/gate', 'Bearer ep_live_test_key'],
      ]);
      expect(JSON.parse(hosts.received[1].body).entity_id).toBe('agent-v2');
    } finally {
      vi.unstubAllEnvs();
      await hosts.close();
    }
  });

  it('strips a trailing slash from baseUrl', () => {
    const mockFetch = makeFetch({ status: 'ok' });
    const client = new EPClient({
      baseUrl: 'https://example.com/',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    client.health();
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://example.com/api/health');
  });

  it('strips every trailing slash but preserves interior slashes', () => {
    const mockFetch = makeFetch({ status: 'ok' });
    const client = new EPClient({
      baseUrl: 'https://example.com/path///',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    client.health();
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://example.com/path/api/health');
  });

  it('handles a long non-trailing slash run without backtracking', () => {
    const mockFetch = makeFetch({ status: 'ok' });
    const baseUrl = `https://example.com/${'/'.repeat(100_000)}path`;
    const client = new EPClient({
      baseUrl,
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    client.health();
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${baseUrl}/api/health`);
  });

  it('uses a custom base URL', () => {
    const { client, mockFetch } = makeClient({ status: 'ok' });
    const customClient = new EPClient({
      baseUrl: 'https://staging.emiliaprotocol.ai',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    customClient.health();
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://staging.emiliaprotocol.ai/api/health');
  });

  it('sends the API key as a Bearer token on authenticated endpoints', async () => {
    const payload = {
      receipt: { receipt_id: 'r1', entity_id: 'e1', receipt_hash: 'h', transaction_ref: 'tx', transaction_type: 'purchase', created_at: '2024-01-01' },
    };
    const { client, mockFetch } = makeClient(payload);
    await client.submitReceipt({ entity_id: 'e1', transaction_ref: 'tx', transaction_type: 'purchase', agent_behavior: 'completed' });
    const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect((init.headers as Record<string, string>)['Authorization']).toBe('Bearer ep_live_test_key');
  });

  it('does NOT send Authorization on unauthenticated endpoints', async () => {
    const { client, mockFetch } = makeClient({ status: 'ok' });
    await client.health();
    const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect((init.headers as Record<string, string>)['Authorization']).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 2. HTTP method / path routing
// ---------------------------------------------------------------------------

describe('HTTP method and path routing', () => {
  it('trustProfile — GET /api/trust/profile/:id', async () => {
    const profile = { entity_id: 'merchant-xyz', display_name: 'XYZ', entity_type: 'merchant', current_confidence: 'confident', historical_establishment: true, effective_evidence_current: 5, effective_evidence_historical: 10, compat_score: 90 };
    const { client, mockFetch } = makeClient(profile);
    const result = await client.trustProfile('merchant-xyz');
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/trust/profile/merchant-xyz');
    expect(init.method ?? 'GET').toBe('GET');
    expect((init.headers as Record<string, string>)['Authorization']).toBe('Bearer ep_live_test_key');
    expect(result.entity_id).toBe('merchant-xyz');
    expect(result.current_confidence).toBe('confident');
  });

  it('trustProfile URL-encodes the entity ID', async () => {
    const { client, mockFetch } = makeClient({});
    await client.trustProfile('some entity/special').catch(() => {});
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('some%20entity%2Fspecial');
  });

  it('trustEvaluate — POST /api/trust/evaluate', async () => {
    const evalResult = { entity_id: 'e1', display_name: 'E1', policy_used: 'standard', decision: 'allow', pass: true, confidence: 'confident', reasons: [], appeal_path: '/appeals' };
    const { client, mockFetch } = makeClient(evalResult);
    const result = await client.trustEvaluate('e1', 'standard', { geo: 'US' });
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/trust/evaluate');
    expect(init.method).toBe('POST');
    const body = JSON.parse(init.body as string);
    expect(body.entity_id).toBe('e1');
    expect(body.policy).toBe('standard');
    expect(body.context.geo).toBe('US');
    expect(result.decision).toBe('allow');
  });

  it('trustGate — POST /api/trust/gate', async () => {
    const gateResult = { entity_id: 'agent-v2', action: 'execute_payment', decision: 'allow', policy_used: 'strict', confidence: 'confident' };
    const { client, mockFetch } = makeClient(gateResult);
    const result = await client.trustGate({ entityId: 'agent-v2', action: 'execute_payment', policy: 'strict', valueUsd: 500 });
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/trust/gate');
    expect(init.method).toBe('POST');
    const body = JSON.parse(init.body as string);
    expect(body.entity_id).toBe('agent-v2');
    expect(body.value_usd).toBe(500);
    expect(result.decision).toBe('allow');
  });

  it('stats — GET /api/stats', async () => {
    const statsData = { total_entities: 100, trust_surfaces: 5, automated_checks: 200, trust_policies: 8, mcp_tools: 10 };
    const { client, mockFetch } = makeClient(statsData);
    const result = await client.stats();
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/stats');
    expect(init.method ?? 'GET').toBe('GET');
    expect(result.total_entities).toBe(100);
  });

  it('health — GET /api/health', async () => {
    const { client, mockFetch } = makeClient({ status: 'ok' });
    const result = await client.health();
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/health');
    expect(result.status).toBe('ok');
  });

  it('submitReceipt — POST /api/receipts/submit with auth', async () => {
    const receiptPayload = { receipt: { receipt_id: 'r1', entity_id: 'e1', receipt_hash: 'abc', transaction_ref: 'tx1', transaction_type: 'purchase', created_at: '2024-01-01' } };
    const { client, mockFetch } = makeClient(receiptPayload);
    await client.submitReceipt({ entity_id: 'e1', transaction_ref: 'tx1', transaction_type: 'purchase', agent_behavior: 'completed', delivery_accuracy: 98 });
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/receipts/submit');
    expect(init.method).toBe('POST');
    const headers = init.headers as Record<string, string>;
    expect(headers['Authorization']).toBe('Bearer ep_live_test_key');
    const body = JSON.parse(init.body as string);
    expect(body.delivery_accuracy).toBe(98);
  });

  it('fileDispute — POST /api/disputes/file with auth', async () => {
    const disputeData = { dispute_id: 'dp1', receipt_id: 'r1', status: 'pending', reason: 'fraudulent_receipt', response_deadline: '2024-02-01', _message: 'Dispute filed' };
    const { client, mockFetch } = makeClient(disputeData);
    const result = await client.fileDispute({ receiptId: 'r1', reason: 'fraudulent_receipt', description: 'desc' });
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/disputes/file');
    expect(init.method).toBe('POST');
    const headers = init.headers as Record<string, string>;
    expect(headers['Authorization']).toMatch(/^Bearer /);
    const body = JSON.parse(init.body as string);
    expect(body.receipt_id).toBe('r1');
    expect(result.dispute_id).toBe('dp1');
  });

  it('listPolicies — GET /api/policies with auth for the full policy view', async () => {
    const policiesData = { policies: [{ name: 'standard', family: 'core', description: 'Standard policy' }] };
    const { client, mockFetch } = makeClient(policiesData);
    const result = await client.listPolicies();
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/policies');
    expect(init.method ?? 'GET').toBe('GET');
    expect((init.headers as Record<string, string>)['Authorization']).toBe('Bearer ep_live_test_key');
    expect(result.policies).toHaveLength(1);
  });

  it('createTrustReceipt — POST /api/v1/trust-receipts with auth and snake_case body', async () => {
    const { client, mockFetch } = makeClient({ ...TRUST_RECEIPT, audience: 'ep:org:org_1:production' });
    const receipt = await client.createTrustReceipt({
      organizationId: 'org_1',
      actionType: 'large_payment_release',
      targetResourceId: 'payment_123',
      afterState: { amount: 82000 },
      targetChangedFields: ['amount'],
      amount: 82000,
      currency: 'USD',
      riskFlags: ['amount_threshold'],
    });

    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/v1/trust-receipts');
    expect(init.method).toBe('POST');
    expect((init.headers as Record<string, string>)['Authorization']).toBe('Bearer ep_live_test_key');
    const body = JSON.parse(init.body as string);
    expect(body.organization_id).toBe('org_1');
    expect(body.action_type).toBe('large_payment_release');
    expect(body.target_resource_id).toBe('payment_123');
    expect(body.after_state.amount).toBe(82000);
    expect(body.target_changed_fields).toEqual(['amount']);
    expect(body.risk_flags).toEqual(['amount_threshold']);
    // For whom the receipt is; the request never says it.
    expect(receipt.audience).toBe('ep:org:org_1:production');
    expect(body).not.toHaveProperty('audience');
  });

  it('serializes the runtime policy-rollout action and ordered quorum contract', async () => {
    const { client, mockFetch } = makeClient(TRUST_RECEIPT);
    await client.createTrustReceipt({
      actionType: POLICY_ROLLOUT_ACTION,
      targetResourceId: 'policy_rollout_123',
      quorumPolicy: ORDERED_QUORUM,
    });

    const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    const body = JSON.parse(init.body as string);
    expect(body.action_type).toBe('policy_rollout');
    expect(body.quorum_policy).toEqual({
      mode: 'ordered',
      required: 2,
      approvers: [
        { role: 'controller', approver: 'ap_controller' },
        { role: 'treasurer', approver: 'ap_treasurer' },
      ],
    });
  });

  it('consumeTrustReceipt — POST /api/v1/trust-receipts/:id/consume with action hash', async () => {
    const { client, mockFetch } = makeClient({
      receipt_id: TRUST_RECEIPT.receipt_id,
      status: 'consumed',
      consumed_at: '2026-06-23T00:00:00.000Z',
      consumed_by_system: 'payments-api',
    });
    await client.consumeTrustReceipt(TRUST_RECEIPT.receipt_id, {
      actionHash: 'sha256:action',
      executingSystem: 'payments-api',
      executionReferenceId: 'exec_1',
    });
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`https://www.emiliaprotocol.ai/api/v1/trust-receipts/${TRUST_RECEIPT.receipt_id}/consume`);
    const body = JSON.parse(init.body as string);
    expect(body.action_hash).toBe('sha256:action');
    expect(body.executing_system).toBe('payments-api');
    expect(body.execution_reference_id).toBe('exec_1');
  });

  it('covers the read, signoff-request, and evidence routes in the v1 lifecycle', async () => {
    const state = {
      receipt_id: TRUST_RECEIPT.receipt_id,
      organization_id: 'org_1',
      action_type: 'large_payment_release',
      decision: 'allow_with_signoff',
      enforcement_mode: 'enforce',
      policy_id: 'policy_default_large_payment_release',
      policy_hash: 'sha256:policy',
      action_hash: 'sha256:action',
      expires_at: '2999-01-01T00:00:00.000Z',
      signoff_required: true,
      receipt_status: 'pending_signoff',
      timeline_event_count: 1,
    };
    const signoff = {
      signoff_id: 'sig_1',
      receipt_id: TRUST_RECEIPT.receipt_id,
      action_hash: TRUST_RECEIPT.action_hash,
      initiator_id: 'actor_1',
      approver_id: 'ap_controller',
      expires_at: '2999-01-01T00:00:00.000Z',
      status: 'pending',
    };
    const evidence = {
      receipt: TRUST_RECEIPT,
      timeline: [],
      signoffs: [],
      verification: { verified: true },
    };
    const mockFetch = makeSequenceFetch([
      { payload: state },
      { payload: signoff, status: 201 },
      { payload: evidence },
    ]);
    const client = new EPClient({
      apiKey: 'ep_live_test_key',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });

    await client.getTrustReceipt(TRUST_RECEIPT.receipt_id);
    await client.requestSignoff({
      receiptId: TRUST_RECEIPT.receipt_id,
      approverId: 'ap_controller',
      expiresInMinutes: 30,
      comment: 'Review exact payment action',
    });
    await client.getTrustReceiptEvidence(TRUST_RECEIPT.receipt_id);

    const calls = mockFetch.mock.calls as Array<[string, RequestInit]>;
    expect(calls.map(([url, init]) => ({
      method: init.method ?? 'GET',
      path: url.replace('https://www.emiliaprotocol.ai', ''),
    }))).toEqual([
      { method: 'GET', path: `/api/v1/trust-receipts/${TRUST_RECEIPT.receipt_id}` },
      { method: 'POST', path: '/api/v1/signoffs/request' },
      { method: 'GET', path: `/api/v1/trust-receipts/${TRUST_RECEIPT.receipt_id}/evidence` },
    ]);
    for (const [, init] of calls) {
      expect((init.headers as Record<string, string>)['Authorization']).toBe('Bearer ep_live_test_key');
    }
    expect(JSON.parse(calls[1]![1].body as string)).toEqual({
      receipt_id: TRUST_RECEIPT.receipt_id,
      approver_id: 'ap_controller',
      expires_in_minutes: 30,
      comment: 'Review exact payment action',
    });
  });

  it('issueCommit — POST /api/commit/issue with auth', async () => {
    const commitResult = { decision: 'allow', commit: { commit_id: 'epc_1', action_type: 'transact', entity_id: 'e1', decision: 'allow', status: 'active', expires_at: '2026-01-01', created_at: '2024-01-01' } };
    const { client, mockFetch } = makeClient(commitResult);
    const result = await client.issueCommit({ action_type: 'transact', entity_id: 'e1', policy: 'strict', max_value_usd: 200 });
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/commit/issue');
    expect(init.method).toBe('POST');
    expect((init.headers as Record<string, string>)['Authorization']).toMatch(/^Bearer /);
    expect(result.decision).toBe('allow');
    expect(result.commit.commit_id).toBe('epc_1');
  });

  it('revokeCommit — POST /api/commit/:id/revoke with auth', async () => {
    const revokeResult = { commit_id: 'epc_1', status: 'revoked' as const, revoked_at: '2024-01-02' };
    const { client, mockFetch } = makeClient(revokeResult);
    const result = await client.revokeCommit('epc_1', 'no longer needed');
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/commit/epc_1/revoke');
    expect(init.method).toBe('POST');
    const body = JSON.parse(init.body as string);
    expect(body.reason).toBe('no longer needed');
    expect(result.status).toBe('revoked');
  });
});

// ---------------------------------------------------------------------------
// 3. Query-string parameters
// ---------------------------------------------------------------------------

describe('Query-string parameter handling', () => {
  it('searchEntities appends q, type, min_confidence to URL', async () => {
    const { client, mockFetch } = makeClient({ entities: [] });
    await client.searchEntities('payment', 'agent', 'confident');
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('q=payment');
    expect(url).toContain('type=agent');
    expect(url).toContain('min_confidence=confident');
  });

  it('leaderboard caps limit at 50', async () => {
    const { client, mockFetch } = makeClient({ leaderboard: [] });
    await client.leaderboard(100, 'merchant');
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('limit=50');
  });

  it('domainScore sends domains as comma-separated query param', async () => {
    const { client, mockFetch } = makeClient({ entity_id: 'e1', domains: {} });
    await client.domainScore('e1', ['financial', 'delegation']);
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('domains=financial%2Cdelegation');
  });

  it('verifyDelegation sends action_type as query param', async () => {
    const delegationData = { delegation_id: 'd1', principal_id: 'p1', agent_entity_id: 'a1', scope: {}, expires_at: '2026-01-01', status: 'active' as const, valid: true };
    const { client, mockFetch } = makeClient(delegationData);
    await client.verifyDelegation('d1', 'purchase');
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toContain('action_type=purchase');
  });
});

// ---------------------------------------------------------------------------
// v1 receipt lifecycle helper
// ---------------------------------------------------------------------------

describe('requireReceipt wrapper', () => {
  it('creates and consumes a receipt before running the mutation, then attests execution', async () => {
    const mockFetch = makeSequenceFetch([
      { payload: TRUST_RECEIPT },
      {
        payload: {
          receipt_id: TRUST_RECEIPT.receipt_id,
          status: 'consumed',
          consumed_at: '2026-06-23T00:00:00.000Z',
          consumed_by_system: 'payments-api',
          execution_reference_id: 'exec_ref_1',
        },
      },
      {
        payload: {
          receipt_id: TRUST_RECEIPT.receipt_id,
          status: 'executed',
          binding_status: 'match',
          executed_action_hash: TRUST_RECEIPT.action_hash,
          approved_action_hash: TRUST_RECEIPT.action_hash,
          execution_integrity: { binding_status: 'match' },
        },
        status: 201,
      },
    ]);
    const client = new EPClient({
      apiKey: 'ep_live_test_key',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });

    const runMutation = vi.fn().mockImplementation(async () => {
      expect(mockFetch).toHaveBeenCalledTimes(2);
      return { payment_id: 'payment_123', execution_id: 'exec_1' };
    });

    const out = await client.requireReceipt({
      actionType: 'large_payment_release',
      targetResourceId: 'payment_123',
      afterState: { amount: 82000 },
      executingSystem: 'payments-api',
      executionReferenceId: 'exec_ref_1',
      observedAction: ({ receipt }) => receipt.canonical_action,
      executionId: (result) => (result as { execution_id: string }).execution_id,
    }, runMutation);

    expect(runMutation).toHaveBeenCalledOnce();
    expect(out.result.payment_id).toBe('payment_123');
    expect(out.consume.status).toBe('consumed');
    expect(out.executionStatus).toBe('attested');
    expect(out.execution?.binding_status).toBe('match');
    const paths = mockFetch.mock.calls.map(([url]) => String(url).replace('https://www.emiliaprotocol.ai', ''));
    expect(paths).toEqual([
      '/api/v1/trust-receipts',
      `/api/v1/trust-receipts/${TRUST_RECEIPT.receipt_id}/consume`,
      `/api/v1/trust-receipts/${TRUST_RECEIPT.receipt_id}/execution`,
    ]);
    const executionBody = JSON.parse((mockFetch.mock.calls[2]?.[1] as RequestInit).body as string);
    expect(executionBody.executed_action).toEqual(TRUST_RECEIPT.canonical_action);
    expect(executionBody.observed_action).toEqual(TRUST_RECEIPT.canonical_action);
    expect(executionBody.execution_id).toBe('exec_1');
  });

  it('does not manufacture execution evidence from the approved plan when no observation is supplied', async () => {
    const mockFetch = makeSequenceFetch([
      { payload: TRUST_RECEIPT },
      {
        payload: {
          receipt_id: TRUST_RECEIPT.receipt_id,
          status: 'consumed',
          consumed_at: '2026-06-23T00:00:00.000Z',
          consumed_by_system: 'payments-api',
        },
      },
    ]);
    const client = new EPClient({
      apiKey: 'ep_live_test_key',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });

    const out = await client.requireReceipt({
      actionType: 'large_payment_release',
      targetResourceId: 'payment_123',
      executingSystem: 'payments-api',
    }, async () => ({ payment_id: 'payment_123' }));

    expect(out.result.payment_id).toBe('payment_123');
    expect(out.executionStatus).toBe('unobserved');
    expect(out.execution).toBeUndefined();
    expect(mockFetch).toHaveBeenCalledTimes(2);
  });

  it('fails closed after requesting signoff when no completion hook is supplied', async () => {
    const pendingReceipt = {
      ...TRUST_RECEIPT,
      decision: 'allow_with_signoff',
      signoff_required: true,
      receipt_status: 'pending_signoff',
    };
    const mockFetch = makeSequenceFetch([
      { payload: pendingReceipt },
      {
        payload: {
          signoff_id: 'sig_1',
          receipt_id: TRUST_RECEIPT.receipt_id,
          action_hash: TRUST_RECEIPT.action_hash,
          initiator_id: 'actor_1',
          approver_id: 'ap_controller',
          expires_at: '2999-01-01T00:00:00.000Z',
          status: 'pending',
        },
        status: 201,
      },
    ]);
    const client = new EPClient({
      apiKey: 'ep_live_test_key',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    const runMutation = vi.fn();

    let caught: EPError | undefined;
    try {
      await client.requireReceipt({
        actionType: 'large_payment_release',
        targetResourceId: 'payment_123',
        executingSystem: 'payments-api',
        approverId: 'ap_controller',
      }, runMutation);
    } catch (err) {
      caught = err as EPError;
    }

    expect(caught).toBeInstanceOf(EPError);
    expect(caught?.code).toBe('signoff_required');
    expect(runMutation).not.toHaveBeenCalled();
    const paths = mockFetch.mock.calls.map(([url]) => String(url).replace('https://www.emiliaprotocol.ai', ''));
    expect(paths).toEqual(['/api/v1/trust-receipts', '/api/v1/signoffs/request']);
  });

  it('asks both people when the amount needs two, and one person otherwise', async () => {
    const signoffs = [
      { signoff_id: 'sig_1', approver_id: 'ap_controller' },
      { signoff_id: 'sig_2', approver_id: 'ap_cfo' },
    ];
    for (const [tier, asked] of [
      ['dual', { approver_ids: ['ap_controller', 'ap_cfo'] }],
      ['single', { approver_id: 'ap_controller' }],
    ] as const) {
      const mockFetch = makeSequenceFetch([
        { payload: { ...TRUST_RECEIPT, signoff_required: true, signoff_tier: tier, receipt_status: 'pending_signoff' } },
        { payload: { receipt_id: TRUST_RECEIPT.receipt_id, status: 'pending', approvals_required: 2, signoffs }, status: 201 },
        { payload: { receipt_id: TRUST_RECEIPT.receipt_id, status: 'consumed' } },
      ]);
      const client = new EPClient({ apiKey: 'ep_live_test_key', fetchImpl: mockFetch as unknown as typeof fetch });
      const onSignoffRequired = vi.fn(async () => true);

      await client.requireReceipt({
        actionType: 'large_payment_release',
        targetResourceId: 'payment_123',
        executingSystem: 'payments-api',
        approverId: 'ap_controller',
        approverIds: ['ap_controller', 'ap_cfo'],
        onSignoffRequired,
      }, async () => ({ payment_id: 'payment_123' }));

      const [, init] = mockFetch.mock.calls[1] as unknown as [string, RequestInit];
      expect(JSON.parse(init.body as string)).toEqual({ receipt_id: TRUST_RECEIPT.receipt_id, ...asked });
      expect(onSignoffRequired).toHaveBeenCalledWith(expect.objectContaining({
        signoff: expect.objectContaining({ signoffs }),
      }));
    }
  });

  it('fails closed when the receipt needs a signoff and nobody is named', async () => {
    const mockFetch = makeSequenceFetch([
      { payload: { ...TRUST_RECEIPT, signoff_required: true, signoff_tier: 'single', receipt_status: 'pending_signoff' } },
    ]);
    const client = new EPClient({ apiKey: 'ep_live_test_key', fetchImpl: mockFetch as unknown as typeof fetch });
    const runMutation = vi.fn();
    await expect(client.requireReceipt({
      actionType: 'large_payment_release',
      targetResourceId: 'payment_123',
      executingSystem: 'payments-api',
      // Two names do not say which of them approves a one-person receipt.
      approverIds: ['ap_controller', 'ap_cfo'],
    }, runMutation)).rejects.toMatchObject({ code: 'missing_approver_id' });
    expect(runMutation).not.toHaveBeenCalled();
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it('does not run the mutation when consume fails', async () => {
    const mockFetch = makeSequenceFetch([
      { payload: TRUST_RECEIPT },
      {
        payload: {
          type: 'https://emiliaprotocol.ai/errors/authority_invalid',
          detail: 'Approver authority check failed: no_active_authority',
        },
        status: 403,
      },
    ]);
    const client = new EPClient({
      apiKey: 'ep_live_test_key',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    const runMutation = vi.fn();

    let caught: EPError | undefined;
    try {
      await client.requireReceipt({
        actionType: 'large_payment_release',
        targetResourceId: 'payment_123',
        executingSystem: 'payments-api',
      }, runMutation);
    } catch (err) {
      caught = err as EPError;
    }

    expect(caught).toBeInstanceOf(EPError);
    expect(caught?.status).toBe(403);
    expect(caught?.code).toBe('authority_invalid');
    expect(runMutation).not.toHaveBeenCalled();
    expect(mockFetch).toHaveBeenCalledTimes(2);
  });
});

// ---------------------------------------------------------------------------
// 4. Response parsing and typing
// ---------------------------------------------------------------------------

describe('requireReceipt after the approval is used', () => {
  const RECEIPT_PATH = `/api/v1/trust-receipts/${TRUST_RECEIPT.receipt_id}`;
  const OBSERVED = { amount: 82000 };
  afterEach(() => { vi.restoreAllMocks(); });

  /** A service that gives the approval. `reports` answers what is sent to /execution. */
  function approvedAction(reports: () => Response | Promise<Response>, evidence: () => Response = () => Response.json({})) {
    const sent: unknown[] = [];
    const fetchImpl = vi.fn(async (url: string, init: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === '/api/v1/trust-receipts') return Response.json(TRUST_RECEIPT);
      if (path === `${RECEIPT_PATH}/consume`) return Response.json({ status: 'consumed' });
      if (path === `${RECEIPT_PATH}/evidence`) return evidence();
      expect(path).toBe(`${RECEIPT_PATH}/execution`);
      sent.push(JSON.parse(init.body as string));
      return reports();
    });
    const client = new EPClient({ apiKey: 'ep_live_test_key', fetchImpl: fetchImpl as unknown as typeof fetch });
    const run = <T>(action: () => Promise<T>, more: object = {}) => client.requireReceipt({
      actionType: 'large_payment_release', targetResourceId: 'payment_123', executingSystem: 'payments-api', ...more,
    }, action);
    return { run, sent };
  }
  const problem = (status: number, code: string) => Response.json({ type: `https://emiliaprotocol.ai/errors/${code}`, detail: code }, { status });

  it('reports an action that threw as unknown, by the kind of error, and passes that error on', async () => {
    const { run, sent } = approvedAction(() => Response.json({}, { status: 201 }));
    const timeout = Object.assign(new Error('no answer from https://bank.example/pay?iban=DE02'), { name: 'TimeoutError' });
    await expect(run(async () => { throw timeout; })).rejects.toBe(timeout);
    expect(sent).toEqual([{ outcome: 'indeterminate', reason: 'TimeoutError', executing_system: 'payments-api' }]);
  });

  it.each([
    ['stopped before it began', new ActionNotExecuted('limit exceeded'), { reason: 'stopped_before_start' }],
    ['was refused by the provider', new ActionNotExecuted('card declined', { providerReference: 'err_402' }), { reason: 'refused_by_provider', execution_id: 'err_402' }],
  ])('reports that nothing ran when the action says that it %s', async (_case, error, report) => {
    const { run, sent } = approvedAction(() => Response.json({}, { status: 201 }));
    await expect(run(async () => { throw error; })).rejects.toBe(error);
    expect(sent).toEqual([{ outcome: 'not_executed', ...report, executing_system: 'payments-api' }]);
  });

  it.each([
    ['a text', 'boom'],
    ['an error with a strange name', Object.assign(new Error('x'), { name: 'secret token 123' })],
  ])('sends nothing but "Error" for %s', async (_case, thrown) => {
    const { run, sent } = approvedAction(() => Response.json({}, { status: 201 }));
    await expect(run(async () => { throw thrown; })).rejects.toBe(thrown);
    expect(sent).toEqual([{ outcome: 'indeterminate', reason: 'Error', executing_system: 'payments-api' }]);
  });

  it('says so when the report does not arrive, and still passes the error of the action on', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { run } = approvedAction(() => { throw new Error('offline'); });
    await expect(run(async () => { throw new TypeError('boom'); })).rejects.toThrow('boom');
    expect(warn).toHaveBeenCalledWith(`[emilia] The outcome of ${TRUST_RECEIPT.receipt_id} was not reported: offline`);
  });

  it.each([
    ['the report gets no answer', { observedAction: OBSERVED }, () => { throw new Error('offline'); }, 'offline'],
    ['the report is refused', { observedAction: OBSERVED }, () => problem(403, 'forbidden'), 'forbidden'],
    ['the observation fails', { observedAction: () => { throw new Error('no such payment'); } }, () => problem(500, 'never'), 'no such payment'],
  ])('returns the result of an action that ran when %s', async (_case, more, reports, executionError) => {
    const { run } = approvedAction(reports);
    const out = await run(async () => 'payment_123', more);
    expect(out).toMatchObject({ result: 'payment_123', executionStatus: 'indeterminate', executionError });
    expect(out.execution).toBeUndefined();
  });

  it('returns the result when only the evidence cannot be fetched', async () => {
    const { run } = approvedAction(() => problem(500, 'never'), () => problem(503, 'unavailable'));
    expect(await run(async () => 'payment_123', { fetchEvidence: true }))
      .toMatchObject({ result: 'payment_123', executionStatus: 'unobserved', evidenceError: 'unavailable' });
  });

  it('throws when something else ran than was approved, with the result at hand', async () => {
    const { run } = approvedAction(() => problem(409, 'execution_binding_mismatch'));
    const error = await run(async () => 'payment_123', { observedAction: OBSERVED }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(EPError);
    expect(error).toMatchObject({ status: 409, code: 'execution_binding_mismatch', result: 'payment_123' });
  });
});

describe('Response parsing', () => {
  it('confirmReceipt parses confirmed and recorded_at fields', async () => {
    const confirmData = { receipt_id: 'r1', confirmed: true, recorded_at: '2024-06-01T00:00:00Z' };
    const { client } = makeClient(confirmData);
    const result = await client.confirmReceipt('r1', true);
    expect(result.confirmed).toBe(true);
    expect(result.recorded_at).toBe('2024-06-01T00:00:00Z');
  });

  it('lineage parses predecessors and successors arrays', async () => {
    const lineageData = { entity_id: 'e2', predecessors: [{ from: 'e1', reason: 'rebrand', status: 'approved' }], successors: [] };
    const { client } = makeClient(lineageData);
    const result = await client.lineage('e2');
    expect(result.predecessors).toHaveLength(1);
    expect(result.predecessors![0].from).toBe('e1');
  });

  it('principalLookup returns principal with entities and bindings', async () => {
    const lookupData = {
      principal: { principal_id: 'pp1', display_name: 'Acme', principal_type: 'org', status: 'active' },
      entities: [{ entity_id: 'e1', display_name: 'E1', entity_type: 'agent' }],
      bindings: [{ binding_type: 'github_org', binding_target: 'acme', status: 'verified', provenance: 'oauth' }],
    };
    const { client } = makeClient(lookupData);
    const result = await client.principalLookup('pp1');
    expect(result.principal.principal_id).toBe('pp1');
    expect(result.entities).toHaveLength(1);
  });

  it('verifyReceipt returns receipt_id, anchored, verified fields', async () => {
    const verifyData = { receipt_id: 'r1', receipt_hash: 'abc123', anchored: true, verified: true };
    const { client } = makeClient(verifyData);
    const result = await client.verifyReceipt('r1');
    expect(result.verified).toBe(true);
    expect(result.anchored).toBe(true);
  });

  it('bindReceiptToCommit returns status fulfilled and receipt_id', async () => {
    const bindData = { commit_id: 'epc_1', status: 'fulfilled' as const, receipt_id: 'r_abc' };
    const { client } = makeClient(bindData);
    const result = await client.bindReceiptToCommit('epc_1', 'r_abc');
    expect(result.status).toBe('fulfilled');
    expect(result.receipt_id).toBe('r_abc');
  });
});

// ---------------------------------------------------------------------------
// 5. Error handling — 4xx / 5xx responses throw EPError
// ---------------------------------------------------------------------------

describe('EPError thrown on non-2xx responses', () => {
  it('throws EPError on 404 with correct status', async () => {
    const { client } = makeClient({ error: 'Entity not found', code: 'not_found' }, 404);
    await expect(client.trustProfile('no-such-entity')).rejects.toThrow(EPError);
  });

  it('EPError.status reflects the HTTP status code', async () => {
    const { client } = makeClient({ error: 'Not found', code: 'not_found' }, 404);
    let caught: EPError | undefined;
    try {
      await client.trustProfile('no-such-entity');
    } catch (err) {
      caught = err as EPError;
    }
    expect(caught).toBeInstanceOf(EPError);
    expect(caught!.status).toBe(404);
  });

  it('EPError.code reflects the API-level error code', async () => {
    const { client } = makeClient({ error: 'Unauthorized', code: 'unauthorized' }, 401);
    let caught: EPError | undefined;
    try {
      await client.submitReceipt({ entity_id: 'e1', transaction_ref: 'tx', transaction_type: 'purchase' });
    } catch (err) {
      caught = err as EPError;
    }
    expect(caught!.code).toBe('unauthorized');
  });

  it('EPError.message uses the API error string when present', async () => {
    const { client } = makeClient({ error: 'Rate limit exceeded' }, 429);
    let caught: EPError | undefined;
    try {
      await client.stats();
    } catch (err) {
      caught = err as EPError;
    }
    expect(caught!.message).toBe('Rate limit exceeded');
  });

  it('EPError.message falls back to generic when no error field', async () => {
    const { client } = makeClient({}, 500);
    let caught: EPError | undefined;
    try {
      await client.stats();
    } catch (err) {
      caught = err as EPError;
    }
    expect(caught!.message).toMatch(/EP API error: 500/);
  });

  it('EPError.message and code understand problem-details bodies', async () => {
    const { client } = makeClient({
      type: 'https://emiliaprotocol.ai/errors/authority_invalid',
      detail: 'Approver authority check failed',
    }, 403);
    let caught: EPError | undefined;
    try {
      await client.stats();
    } catch (err) {
      caught = err as EPError;
    }
    expect(caught!.message).toBe('Approver authority check failed');
    expect(caught!.code).toBe('authority_invalid');
  });

  it('throws EPError on 403', async () => {
    const { client } = makeClient({ error: 'Forbidden', code: 'forbidden' }, 403);
    await expect(client.listPolicies()).rejects.toMatchObject({ status: 403, code: 'forbidden' });
  });

  it('EPError name is "EPError"', async () => {
    const { client } = makeClient({ error: 'Bad request' }, 400);
    let caught: EPError | undefined;
    try {
      await client.health();
    } catch (err) {
      caught = err as EPError;
    }
    expect(caught!.name).toBe('EPError');
  });
});

// ---------------------------------------------------------------------------
// 6. Missing API key
// ---------------------------------------------------------------------------

describe('Missing API key behavior', () => {
  it('client with no apiKey does not send Authorization header', async () => {
    const mockFetch = makeFetch({ policies: [] });
    const client = new EPClient({ fetchImpl: mockFetch as unknown as typeof fetch });
    await client.listPolicies();
    const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers['Authorization']).toBeUndefined();
  });

  it('client with empty string apiKey does not send Authorization header', async () => {
    const mockFetch = makeFetch({ policies: [] });
    const client = new EPClient({ apiKey: '', fetchImpl: mockFetch as unknown as typeof fetch });
    await client.listPolicies();
    const [, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers['Authorization']).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 7. Timeout / AbortController
// ---------------------------------------------------------------------------

describe('AbortController timeout', () => {
  it('throws EPError with code "timeout" when fetch is aborted', async () => {
    const abortError = new DOMException('The operation was aborted', 'AbortError');
    const mockFetch = vi.fn().mockRejectedValue(abortError) as MockFetch;
    const client = new EPClient({
      apiKey: 'ep_live_key',
      timeout: 1,
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    let caught: EPError | undefined;
    try {
      await client.health();
    } catch (err) {
      caught = err as EPError;
    }
    expect(caught).toBeInstanceOf(EPError);
    expect(caught!.code).toBe('timeout');
    expect(caught!.message).toMatch(/timed out/i);
  });
});

// ---------------------------------------------------------------------------
// 8. Network errors
// ---------------------------------------------------------------------------

describe('Network error handling', () => {
  it('wraps a generic fetch failure as EPError with code "network_error"', async () => {
    const mockFetch = vi.fn().mockRejectedValue(new Error('DNS lookup failed')) as MockFetch;
    const client = new EPClient({
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    let caught: EPError | undefined;
    try {
      await client.health();
    } catch (err) {
      caught = err as EPError;
    }
    expect(caught).toBeInstanceOf(EPError);
    expect(caught!.code).toBe('network_error');
    expect(caught!.message).toBe('DNS lookup failed');
  });
});

// ---------------------------------------------------------------------------
// 9. Additional method coverage
// ---------------------------------------------------------------------------

describe('Additional public methods', () => {
  it('registerEntity — POST /api/entities/register', async () => {
    const regData = { entity: { entity_id: 'new-agent', display_name: 'New Agent' }, api_key: 'ep_live_newkey' };
    const { client, mockFetch } = makeClient(regData);
    const result = await client.registerEntity({ entityId: 'new-agent', displayName: 'New Agent', entityType: 'agent', description: 'test', capabilities: ['payment'] });
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/entities/register');
    expect(init.method).toBe('POST');
    const body = JSON.parse(init.body as string);
    expect(body.entity_type).toBe('agent');
    expect(result.api_key).toBe('ep_live_newkey');
  });

  it('installPreflight — POST /api/trust/install-preflight', async () => {
    const preflightData = { entity_id: 'mcp-server-1', display_name: 'MCP Server 1', decision: 'allow', policy_used: 'mcp_server_safe_v1', confidence: 'confident', score: 95 };
    const { client, mockFetch } = makeClient(preflightData);
    const result = await client.installPreflight('mcp-server-1', 'mcp_server_safe_v1', { host: 'claude-desktop' });
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/trust/install-preflight');
    expect(init.method).toBe('POST');
    const body = JSON.parse(init.body as string);
    expect(body.context?.host).toBe('claude-desktop');
    expect(result.decision).toBe('allow');
  });

  it('createDelegation — POST /api/delegations/create with auth', async () => {
    const delegData = { delegation_id: 'del1', principal_id: 'p1', agent_entity_id: 'a1', scope: {}, expires_at: '2026-12-31', status: 'active' as const };
    const { client, mockFetch } = makeClient(delegData);
    const result = await client.createDelegation({ principalId: 'p1', agentEntityId: 'a1', scope: ['purchase'], maxValueUsd: 1000, expiresAt: '2026-12-31' });
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/delegations/create');
    expect(init.method).toBe('POST');
    const headers = init.headers as Record<string, string>;
    expect(headers['Authorization']).toMatch(/^Bearer /);
    const body = JSON.parse(init.body as string);
    expect(body.max_value_usd).toBe(1000);
    expect(result.delegation_id).toBe('del1');
  });

  it('disputeStatus — GET /api/disputes/:id', async () => {
    const disputeData = { dispute_id: 'dp1', receipt_id: 'r1', status: 'pending' as const, reason: 'other' as const };
    const { client, mockFetch } = makeClient(disputeData);
    const result = await client.disputeStatus('dp1');
    const [url] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/disputes/dp1');
    expect(result.status).toBe('pending');
  });

  it('getCommitStatus — GET /api/commit/:id with auth', async () => {
    const statusData = { commit: { commit_id: 'epc_1', action_type: 'transact', entity_id: 'e1', decision: 'allow', status: 'active', expires_at: '2026-01-01', created_at: '2024-01-01' } };
    const { client, mockFetch } = makeClient(statusData);
    const result = await client.getCommitStatus('epc_1');
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://www.emiliaprotocol.ai/api/commit/epc_1');
    expect((init.headers as Record<string, string>)['Authorization']).toMatch(/^Bearer /);
    expect(result.commit.commit_id).toBe('epc_1');
  });
});
