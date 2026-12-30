/**
 * EP GovGuard + FinGuard v1 API — integration tests.
 * @license Apache-2.0
 *
 * Exercises every v1 route's happy path + every documented invariant from
 * MD §5 / §6 / §12. Supabase is mocked at the @/lib/write-guard +
 * @/lib/supabase boundary; routes are imported and invoked directly with
 * a synthetic NextRequest.
 *
 * Coverage targets:
 *   POST   /api/v1/trust-receipts            create (happy + actor-mismatch + missing fields + observe mode)
 *   GET    /api/v1/trust-receipts/:id        read (happy + 404 + corrupted)
 *   POST   /api/v1/trust-receipts/:id/consume   consume (happy + already-consumed + expired + hash-mismatch + signoff-required + signoff-rejected)
 *   GET    /api/v1/trust-receipts/:id/evidence  evidence (happy)
 *   POST   /api/v1/signoffs/request          request (happy + already-requested + signoff-not-required)
 *   POST   /api/v1/signoffs/:id/approve      approve (happy + self-approval + hash-mismatch + expired + already-decided)
 *   POST   /api/v1/signoffs/:id/reject       reject (happy)
 */

import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';
import crypto from 'node:crypto';

// These integration cases use a mocked Supabase with no authority registry, so
// every resolveAuthority() call returns registry_unavailable. Authority
// enforcement now defaults to enforce_default (fail closed), which would refuse
// every mint here for a reason these cases are not about. Pin the observe-only
// mode explicitly for this suite rather than weakening the shipped default.
const previousAuthorityEnforcement = process.env.EP_AUTHORITY_ENFORCEMENT;
process.env.EP_AUTHORITY_ENFORCEMENT = 'shadow';
afterAll(() => {
  if (previousAuthorityEnforcement === undefined) delete process.env.EP_AUTHORITY_ENFORCEMENT;
  else process.env.EP_AUTHORITY_ENFORCEMENT = previousAuthorityEnforcement;
});

// ─── Mocks ────────────────────────────────────────────────────────────────

const mockGetGuardedClient = vi.fn();
const mockAuthenticateRequest = vi.fn();
const mockAuthenticateCloudRequest = vi.fn();

vi.mock('@/lib/write-guard', () => ({
  getGuardedClient: (...args) => mockGetGuardedClient(...args),
}));
vi.mock('@/lib/supabase', () => ({
  authenticateRequest: (...args) => mockAuthenticateRequest(...args),
  // Real implementation, not a stub: routes derive the actor's string id
  // through this; string-mocked entities pass through unchanged.
  authEntityId: (auth) => {
    const e = auth?.entity;
    if (typeof e === 'string') return e;
    return e?.entity_id || e?.id || '';
  },
  getServiceClient: vi.fn(), // kept so any indirect import doesn't crash
}));
vi.mock('@/lib/cloud/auth', () => ({
  authenticateCloudRequest: (...args) => mockAuthenticateCloudRequest(...args),
}));
vi.mock('../lib/logger.js', () => ({
  logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));
vi.mock('@/lib/logger.js', () => ({
  logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

// Routes import after mocks register.
import { POST as createReceipt } from '../app/api/v1/trust-receipts/route.js';
import { GET as readReceipt } from '../app/api/v1/trust-receipts/[receiptId]/route.js';
import { POST as consumeReceipt } from '../app/api/v1/trust-receipts/[receiptId]/consume/route.js';
import { GET as readEvidence } from '../app/api/v1/trust-receipts/[receiptId]/evidence/route.js';
import { POST as requestSignoff } from '../app/api/v1/signoffs/request/route.js';
import { POST as approveSignoff } from '../app/api/v1/signoffs/[signoffId]/approve/route.js';
import { POST as rejectSignoff } from '../app/api/v1/signoffs/[signoffId]/reject/route.js';
import { POST as attestExecution } from '../app/api/v1/trust-receipts/[receiptId]/execution/route.js';
import { POST as registerApproverOptions } from '../app/api/v1/approvers/webauthn/register-options/route.js';
import { POST as registerApproverVerify } from '../app/api/v1/approvers/webauthn/register-verify/route.js';
import { executedActionHash } from '../lib/execution/integrity.js';
import { buildExecutionBindingContract } from '../lib/execution/binding-contract.js';

// ─── Helpers ──────────────────────────────────────────────────────────────

/** Make a real Request so body-limit defenses are exercised in route tests. */
function req(body, token) {
  return new Request('https://www.emiliaprotocol.ai/api/v1/test', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body ?? {}),
  });
}

function oversizedReq(bytes) {
  const body = JSON.stringify({ blob: 'x'.repeat(bytes) });
  return new Request('https://www.emiliaprotocol.ai/api/v1/test', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
  });
}

/**
 * Build a Supabase chain that resolves to the given value. Selects with
 * `{ count, head: true }` get a count payload via the select-call branch.
 */
function makeChain(resolveValue) {
  const chain = {
    select: vi.fn().mockReturnThis(),
    eq: vi.fn().mockReturnThis(),
    is: vi.fn().mockReturnThis(),
    in: vi.fn().mockReturnThis(),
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

/** Build a Supabase client whose .from(table) returns the chain for that table. */
function makeSupabase(tables) {
  return {
    rpc: vi.fn().mockResolvedValue({
      data: { consumed_at: new Date().toISOString() },
      error: null,
    }),
    from: vi.fn((table) => {
      const cfg = tables[table] ?? { resolve: { data: null, error: null } };
      return makeChain(cfg.resolve);
    }),
  };
}

/**
 * Build an audit-events client that returns only the columns named by
 * `.select(...)`, matching Supabase projection behavior. This keeps
 * creator-bound route tests from receiving actor_id unless the route asks for it.
 */
function makeProjectionAwareAuditSupabase(events) {
  const selectAuditEvents = vi.fn((projection) => {
    const columns = projection.split(',').map((column) => column.trim());
    const projectedEvents = events.map((event) => Object.fromEntries(
      columns
        .filter((column) => Object.prototype.hasOwnProperty.call(event, column))
        .map((column) => [column, event[column]]),
    ));
    return makeChain({ data: projectedEvents, error: null });
  });

  return {
    client: {
      rpc: vi.fn().mockResolvedValue({
        data: { consumed_at: new Date().toISOString() },
        error: null,
      }),
      from: vi.fn((table) => {
        const chain = makeChain({ data: null, error: null });
        if (table === 'audit_events') chain.select = selectAuditEvents;
        return chain;
      }),
    },
    selectAuditEvents,
  };
}

/** Authenticate as a given entity. */
function authedAs(entity, extra = {}) {
  const normalized = typeof entity === 'string'
    ? { entity_id: entity, organization_id: 'org_1' }
    : entity;
  mockAuthenticateRequest.mockResolvedValue({ entity: normalized, ...extra });
}

const VALID_RECEIPT_ID = 'tr_' + 'c'.repeat(32);

// Byte-identical to lib/webauthn.js canonicalize / packages/verify canonicalize.
function canonForTest(v) {
  if (v === null || v === undefined) return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonForTest).join(',')}]`;
  if (typeof v === 'object') {
    return `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonForTest(v[k])).join(',')}}`;
  }
  return JSON.stringify(v);
}

/**
 * Build a REAL Class-A signoff decision + its enrolled credential row, the way
 * the approve-webauthn route records them. The signed context binds `actionHash`
 * and the authenticator-data flags byte controls the user-verification signal:
 *   flags 0x05 = UP|UV  → a genuine user-verified (biometric/PIN) assertion
 *   flags 0x01 = UP only → present-but-not-verified (must be refused at consume)
 * rpId defaults to 'emiliaprotocol.ai' — what getRpConfig() resolves to under
 * NODE_ENV=test — so the consume route's rpId scope check matches.
 */
function makeClassASignoffEvidence({
  approverId = 'ap_controller',
  actionHash = 'a',
  flags = 0x05,
  rpId = 'emiliaprotocol.ai',
  credentialId = 'cred_ap_controller',
} = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const context = {
    ep_version: '1.0',
    context_type: 'ep.signoff.v1',
    action_hash: actionHash,
    approver: approverId,
    initiator: 'user_1',
    nonce: 'sig_' + 'c'.repeat(32),
    issued_at: '2026-06-09T17:21:05.000Z',
    expires_at: '2026-06-09T17:26:05.000Z',
    display_hash: 'd'.repeat(64),
  };
  const challenge = crypto.createHash('sha256').update(canonForTest(context), 'utf8').digest().toString('base64url');
  const clientData = Buffer.from(
    JSON.stringify({ type: 'webauthn.get', challenge, origin: 'https://www.emiliaprotocol.ai' }),
    'utf8',
  );
  const authData = Buffer.concat([
    crypto.createHash('sha256').update(rpId, 'utf8').digest(),
    Buffer.from([flags]),
    Buffer.from([0, 0, 0, 9]),
  ]);
  const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientData).digest()]);
  const signature = crypto.sign('sha256', signed, privateKey);
  const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  return {
    // guard.signoff.approved after_state, as approve-webauthn writes it.
    approvedAfterState: {
      signoff_id: 'sig_1',
      approver_id: approverId,
      key_class: 'A',
      context,
      context_hash: crypto.createHash('sha256').update(canonForTest(context), 'utf8').digest('hex'),
      webauthn: {
        credential_id: credentialId,
        authenticator_data: authData.toString('base64url'),
        client_data_json: clientData.toString('base64url'),
        signature: signature.toString('base64url'),
      },
    },
    // approver_credentials row the consume route loads to re-verify the
    // credential is still a live, org-bound Class-A key owned by this approver.
    credentialRow: {
      organization_id: 'org_1',
      approver_id: approverId,
      credential_id: credentialId,
      public_key_spki: spki,
      key_class: 'A',
      valid_from: '2020-01-01T00:00:00.000Z',
      valid_to: '2999-01-01T00:00:00.000Z',
      revoked_at: null,
    },
  };
}

beforeEach(() => {
  mockGetGuardedClient.mockReset();
  mockAuthenticateRequest.mockReset();
  mockAuthenticateCloudRequest.mockReset();
});

describe('v1 guard rail body limits', () => {
  it('rejects oversized trust-receipt create bodies before DB work', async () => {
    authedAs('user_1');
    const res = await createReceipt(oversizedReq(257 * 1024));
    expect(res.status).toBe(413);
    expect(mockGetGuardedClient).not.toHaveBeenCalled();
  });

  it('rejects oversized consume bodies before DB work', async () => {
    authedAs('user_1');
    const res = await consumeReceipt(oversizedReq(33 * 1024), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(413);
    expect(mockGetGuardedClient).not.toHaveBeenCalled();
  });

  it('rejects oversized signoff-request bodies before DB work', async () => {
    authedAs('user_1');
    const res = await requestSignoff(oversizedReq(65 * 1024));
    expect(res.status).toBe(413);
    expect(mockGetGuardedClient).not.toHaveBeenCalled();
  });

  it('rejects oversized bearer signoff decision bodies before DB work', async () => {
    authedAs('user_1');
    const approve = await approveSignoff(oversizedReq(33 * 1024), {
      params: Promise.resolve({ signoffId: 'sig_1' }),
    });
    const reject = await rejectSignoff(oversizedReq(33 * 1024), {
      params: Promise.resolve({ signoffId: 'sig_1' }),
    });

    expect(approve.status).toBe(413);
    expect(reject.status).toBe(413);
    expect(mockGetGuardedClient).not.toHaveBeenCalled();
  });

  it('rejects oversized execution-attestation bodies before DB work', async () => {
    authedAs('user_1');
    const res = await attestExecution(oversizedReq(257 * 1024), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(413);
    expect(mockGetGuardedClient).not.toHaveBeenCalled();
  });

  it('rejects oversized Class-A enrollment bodies before DB work', async () => {
    authedAs('user_1');
    const options = await registerApproverOptions(oversizedReq(33 * 1024));
    const verify = await registerApproverVerify(oversizedReq(257 * 1024));

    expect(options.status).toBe(413);
    expect(verify.status).toBe(413);
    expect(mockGetGuardedClient).not.toHaveBeenCalled();
  });
});

// ─── POST /api/v1/trust-receipts ──────────────────────────────────────────

describe('POST /api/v1/trust-receipts', () => {
  it('returns 401 when unauthenticated', async () => {
    mockAuthenticateRequest.mockResolvedValue({ error: 'no auth' });
    const res = await createReceipt(req({}));
    expect(res.status).toBe(401);
  });

  it('returns 400 when a required action field is missing', async () => {
    authedAs('user_1');
    const res = await createReceipt(req({ target_resource_id: 'y' }));
    expect(res.status).toBe(400);
  });

  it('returns 403 when the authenticated entity is not org-bound', async () => {
    authedAs({ entity_id: 'user_1' });
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'benefit_bank_account_change',
      target_resource_id: 'recipient_1',
    }));
    expect(res.status).toBe(403);
    const body = await res.json();
    expect(`${body.code ?? ''} ${body.type ?? ''}`).toMatch(/entity_not_org_bound/);
  });

  it('returns 403 when body actor_id mismatches authenticated entity', async () => {
    authedAs('user_real');
    mockGetGuardedClient.mockReturnValue(makeSupabase({ audit_events: { resolve: { data: null, error: null } } }));
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'benefit_bank_account_change',
      target_resource_id: 'r',
      actor_id: 'user_imposter',
    }));
    expect(res.status).toBe(403);
    const body = await res.json();
    // epProblem renders the error-code into a Title-Cased title; the body
    // contains the full code and detail. Check across all surfaced fields.
    const surfaced = `${body.code ?? ''} ${body.title ?? ''} ${body.detail ?? ''}`;
    expect(surfaced).toMatch(/actor[\s_]?id/i);
  });

  it('lets the authenticated admin tenant key create only its exact rollout receipt', async () => {
    mockAuthenticateCloudRequest.mockResolvedValue({
      tenantId: '33333333-3333-4333-8333-333333333333',
      environment: 'production',
      permissions: ['admin'],
      keyId: 'key-abc123',
    });
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: null, error: null } },
    }));
    const afterState = {
      policy_id: '11111111-1111-4111-8111-111111111111',
      policy_key: 'strict',
      policy_version: 2,
      policy_rules: { deny: ['compromised'] },
      policy_mode: 'mutual',
      policy_status: 'active',
      environment: 'production',
      strategy: 'immediate',
      canary_pct: null,
      metadata: {},
    };
    const body = {
      organization_id: '33333333-3333-4333-8333-333333333333',
      action_type: 'policy_rollout',
      target_resource_id: 'policy:strict',
      executing_key_id: 'key-abc123',
      rollout_policy_id: afterState.policy_id,
      rollout_policy_key: afterState.policy_key,
      rollout_policy_version: afterState.policy_version,
      rollout_policy_rules: afterState.policy_rules,
      rollout_policy_mode: afterState.policy_mode,
      rollout_policy_status: afterState.policy_status,
      rollout_environment: afterState.environment,
      rollout_strategy: afterState.strategy,
      rollout_canary_pct: null,
      rollout_metadata: {},
      before_state: { active_rollouts: [] },
      after_state: afterState,
      expires_in_sec: 900,
      enforcement_mode: 'enforce',
    };

    const issued = await createReceipt(req(body, 'ept_live_admin'));
    expect(issued.status).toBe(201);
    const issuedBody = await issued.json();
    expect(issuedBody).toMatchObject({
      signoff_required: true,
      required_assurance: 'A',
      receipt_status: 'pending_signoff',
    });
    expect(issuedBody.canonical_action).toMatchObject({
      executing_key_id: 'key-abc123',
      rollout_policy_key: 'strict',
      rollout_environment: 'production',
    });

    const wrongKey = await createReceipt(req({
      ...body,
      executing_key_id: 'key-attacker',
    }, 'ept_live_admin'));
    expect(wrongKey.status).toBe(403);
    expect((await wrongKey.json()).type).toContain('executing_key_mismatch');

    const wrongAction = await createReceipt(req({
      organization_id: body.organization_id,
      action_type: 'benefit_bank_account_change',
      target_resource_id: 'recipient:1',
    }, 'ept_live_admin'));
    expect(wrongAction.status).toBe(403);
    expect((await wrongAction.json()).type).toContain('cloud_guard_action_forbidden');
  });

  it('lets an approval_request tenant key mint only an enforced, bounded payment approval', async () => {
    mockAuthenticateCloudRequest.mockResolvedValue({
      tenantId: '33333333-3333-4333-8333-333333333333',
      environment: 'production',
      permissions: ['approval_request'],
      keyId: 'key-approval',
    });
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: null, error: null } },
    }));

    const body = {
      organization_id: '33333333-3333-4333-8333-333333333333',
      action_type: 'large_payment_release',
      target_resource_id: 'payment:1842',
      amount: 82000,
      currency: 'USD',
      counterparty_name: 'Acme Medical Supply',
      payment_destination_hash: `sha256:${'d'.repeat(64)}`,
      expires_in_sec: 3600,
      enforcement_mode: 'enforce',
      action_caid: 'caid:attacker-supplied',
    };
    const issued = await createReceipt(req(body, 'ept_live_approval'));
    expect(issued.status).toBe(201);
    const issuedApproval = await issued.json();
    expect(issuedApproval).toMatchObject({
      signoff_required: true,
      required_assurance: 'A',
      receipt_status: 'pending_signoff',
      canonical_action: {
        action_caid: 'canactid:1:payment.release.1:jcs-sha256:OB6MmOy-3-mT6RZAXQ3q4BwuEzPa8ZRUvZiFCRxyPUM',
        caid_digest: 'sha256:381e8c98ecbedfe993e916405d0deae01c2e1333daf19454bd9885091c723d43',
        caid_action: {
          action_type: 'payment.release.1',
          amount: '82000',
          currency: 'USD',
          beneficiary_account: `sha256:${'d'.repeat(64)}`,
          payment_instruction_id: 'payment:1842',
          memo: 'Acme Medical Supply',
        },
        payment_destination_hash: `sha256:${'d'.repeat(64)}`,
      },
    });
    expect(issuedApproval.canonical_action.action_caid).not.toBe('caid:attacker-supplied');

    const observe = await createReceipt(req({
      ...body,
      enforcement_mode: 'observe',
    }, 'ept_live_approval'));
    expect(observe.status).toBe(403);
    expect((await observe.json()).type).toContain('cloud_approval_enforcement_required');

    const rollout = await createReceipt(req({
      ...body,
      action_type: 'policy_rollout',
    }, 'ept_live_approval'));
    expect(rollout.status).toBe(403);
    expect((await rollout.json()).type).toContain('cloud_guard_action_forbidden');

    const missingDestination = await createReceipt(req({
      ...body,
      payment_destination_hash: undefined,
    }, 'ept_live_approval'));
    expect(missingDestination.status).toBe(400);
    expect((await missingDestination.json()).type).toContain('invalid_payment_destination_hash');

    // Registry v4 closes currency against the pinned ISO 4217 snapshot: a
    // well-formed code absent from the 2026-09-17 edition (ZZZ, BGN, HRK) is
    // refused with the CAID reason.
    for (const currency of ['ZZZ', 'BGN', 'HRK']) {
      const unlisted = await createReceipt(req({ ...body, currency }, 'ept_live_approval'));
      expect(unlisted.status).toBe(400);
      const problem = await unlisted.json();
      expect(problem.type).toContain('invalid_caid_action');
      expect(problem.detail).toContain('mistyped_field:currency');
    }
    // A malformed code was already refused before registry v4 and keeps its
    // invalid_currency error type instead of changing to invalid_caid_action.
    for (const currency of ['usd', 'NOT-A-CURRENCY', 42]) {
      const malformed = await createReceipt(req({ ...body, currency }, 'ept_live_approval'));
      expect(malformed.status).toBe(400);
      expect((await malformed.json()).type).toContain('invalid_currency');
    }
  });

  it('issues a pending_signoff receipt for money-destination changes', async () => {
    authedAs('user_1');
    mockGetGuardedClient.mockReturnValue(makeSupabase({ audit_events: { resolve: { data: null, error: null } } }));
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'benefit_bank_account_change',
      target_resource_id: 'recipient_1',
      target_changed_fields: ['bank_account'],
      before_state: { bank_account_last4: '0001' },
      after_state: { bank_account_last4: '9999' },
    }));
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.signoff_required).toBe(true);
    expect(body.receipt_status).toBe('pending_signoff');
    expect(body.action_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(body.nonce).toMatch(/^nonce_/);
    expect(body.receipt_id).toMatch(/^tr_[0-9a-f]{32}$/);
    expect(body.before_state_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(body.after_state_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(body.canonical_action.target_changed_fields).toEqual(['bank_account']);
    expect(body.execution_binding.required).toBe(true);
    expect(body.execution_binding.required_fields).toContain('target_changed_fields');
    expect(body.execution_binding.required_fields).toContain('after_state_hash');
  });

  it.each([
    ['no list', {}],
    ['a null list', { target_changed_fields: null }],
    ['an empty list', { target_changed_fields: [] }],
    ['a field name the policy does not know', { target_changed_fields: ['account_number'] }],
  ])('holds a vendor bank-account change for a person when the request carries %s', async (_label, extra) => {
    authedAs('user_1');
    mockGetGuardedClient.mockReturnValue(makeSupabase({ audit_events: { resolve: { data: null, error: null } } }));
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'vendor_bank_account_change',
      target_resource_id: 'vendor_1',
      amount: 5_000_000,
      currency: 'USD',
      ...extra,
    }));
    expect(res.status).toBe(201);
    expect(await res.json()).toMatchObject({
      decision: 'allow_with_signoff',
      signoff_required: true,
      required_assurance: 'A',
      receipt_status: 'pending_signoff',
    });
  });

  it('refuses a request whose two changed-field lists disagree', async () => {
    authedAs('user_1');
    mockGetGuardedClient.mockReturnValue(makeSupabase({ audit_events: { resolve: { data: null, error: null } } }));
    const request = (changed_fields: unknown) => createReceipt(req({
      organization_id: 'org_1',
      action_type: 'benefit_address_change',
      target_resource_id: 'recipient_1',
      target_changed_fields: ['display_name'],
      changed_fields,
    }));
    const refused = await request(['mailing_address']);
    expect(refused.status).toBe(400);
    expect((await refused.json()).type).toContain('ambiguous_changed_fields');
    // A list with text that has no canonical form is still a refusal, not a crash.
    expect((await request(['\ud800'])).status).toBe(400);
    expect((await request(['display_name'])).status).toBe(201);
  });

  it('binds payment material into the canonical action and execution contract', async () => {
    authedAs('user_1');
    mockGetGuardedClient.mockReturnValue(makeSupabase({ audit_events: { resolve: { data: null, error: null } } }));
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'large_payment_release',
      target_resource_id: 'payment_1',
      amount: 82000,
      currency: 'USD',
      counterparty_name: 'Acme Widgets',
    }));

    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.canonical_action.amount).toBe(82000);
    expect(body.canonical_action.currency).toBe('USD');
    expect(body.execution_binding.required).toBe(true);
    expect(body.execution_binding.field_values).toMatchObject({
      amount: 82000,
      currency: 'USD',
      counterparty_name: 'Acme Widgets',
      target_resource_id: 'payment_1',
    });
  });

  it('rejects policy-rollout receipt creation by a normal protocol principal', async () => {
    authedAs('user_1');
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'policy_rollout',
      target_resource_id: 'policy:strict',
    }));
    expect(res.status).toBe(403);
    expect((await res.json()).type).toContain('policy_rollout_cloud_key_required');
  });

  it('binds GovGuard destination hashes and program fields on the generic receipt path', async () => {
    authedAs('user_1');
    mockGetGuardedClient.mockReturnValue(makeSupabase({ audit_events: { resolve: { data: null, error: null } } }));
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'gov.vendor_payment_destination_change',
      target_resource_id: 'vendor:VEND-1',
      vendor_id: 'VEND-1',
      agency_id: 'agency_hhs',
      program_id: 'medicaid',
      target_changed_fields: ['bank_account_hash', 'routing_number_hash'],
      destination_hash: 'sha256:destination',
      bank_account_hash: 'sha256:bank',
      routing_number_hash: 'sha256:routing',
    }));

    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.canonical_action).toMatchObject({
      vendor_id: 'VEND-1',
      agency_id: 'agency_hhs',
      program_id: 'medicaid',
      destination_hash: 'sha256:destination',
      bank_account_hash: 'sha256:bank',
      routing_number_hash: 'sha256:routing',
    });
    expect(body.execution_binding.required_fields).toEqual(expect.arrayContaining([
      'vendor_id',
      'agency_id',
      'program_id',
      'destination_hash',
      'bank_account_hash',
      'routing_number_hash',
    ]));
  });

  it('rejects non-numeric amount on amount-tiered government releases', async () => {
    authedAs('user_1');
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'gov.grant_disbursement',
      target_resource_id: 'grant_1',
      amount: '1000000',
      currency: 'USD',
    }));
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(`${body.code ?? ''} ${body.type ?? ''}`).toContain('invalid_amount');
  });

  it('downgrades to observe in observe mode', async () => {
    authedAs('user_1');
    const auditInsert = vi.fn().mockResolvedValue({ data: null, error: null });
    const client = makeSupabase({ audit_events: { resolve: { data: null, error: null } } });
    client.from.mockImplementation((table) => {
      const chain = makeChain({ data: null, error: null });
      if (table === 'audit_events') chain.insert = auditInsert;
      return chain;
    });
    mockGetGuardedClient.mockReturnValue(client);
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'benefit_bank_account_change',
      target_resource_id: 'r',
      target_changed_fields: ['bank_account'],
      enforcement_mode: 'observe',
    }));
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.decision).toBe('observe');
    expect(body.observed_decision).toBe('allow_with_signoff');
    expect(body.receipt_status).toBe('observed');
    const createdEvent = auditInsert.mock.calls
      .map(([event]) => event)
      .find((event) => event.event_type === 'guard.trust_receipt.created');
    expect(createdEvent.after_state).toMatchObject({
      decision: 'observe',
      observed_decision: 'allow_with_signoff',
      enforcement_mode: 'observe',
      receipt_status: 'observed',
    });
  });

  it('honors the documented mode alias for observe', async () => {
    authedAs('user_1');
    mockGetGuardedClient.mockReturnValue(makeSupabase({ audit_events: { resolve: { data: null, error: null } } }));
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'benefit_bank_account_change',
      target_resource_id: 'r',
      target_changed_fields: ['bank_account'],
      mode: 'observe',
    }));
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.enforcement_mode).toBe('observe');
    expect(body.decision).toBe('observe');
    expect(body.observed_decision).toBe('allow_with_signoff');
    expect(body.receipt_status).toBe('observed');
  });

  it('reports an observed hard deny as denied at creation time', async () => {
    authedAs('user_1');
    mockGetGuardedClient.mockReturnValue(makeSupabase({ audit_events: { resolve: { data: null, error: null } } }));
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'benefit_bank_account_change',
      target_resource_id: 'r',
      target_changed_fields: ['bank_account'],
      enforcement_mode: 'observe',
      risk_flags: ['known_compromised_device'],
    }));
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.decision).toBe('observe');
    expect(body.observed_decision).toBe('deny');
    expect(body.receipt_status).toBe('denied');
  });

  it('rejects unknown enforcement_mode', async () => {
    authedAs('user_1');
    const res = await createReceipt(req({
      organization_id: 'org_1',
      action_type: 'x',
      target_resource_id: 'r',
      enforcement_mode: 'panic',
    }));
    expect(res.status).toBe(400);
  });
});

// ─── GET /api/v1/trust-receipts/:id ───────────────────────────────────────

describe('GET /api/v1/trust-receipts/:id', () => {
  it('returns 400 on malformed receipt_id', async () => {
    authedAs('user_1');
    const res = await readReceipt(req(), { params: Promise.resolve({ receiptId: 'not-a-receipt' }) });
    expect(res.status).toBe(400);
  });

  it('returns 404 when no events exist for the receipt', async () => {
    authedAs('user_1');
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: [], error: null } },
    }));
    const res = await readReceipt(req(), {
      params: Promise.resolve({ receiptId: 'tr_' + 'a'.repeat(32) }),
    });
    expect(res.status).toBe(404);
  });

  it('replays the event stream and returns receipt state', async () => {
    authedAs('user_1');
    const baseState = {
      organization_id: 'org_1',
      action_type: 'benefit_bank_account_change',
      decision: 'allow_with_signoff',
      enforcement_mode: 'enforce',
      policy_id: 'p1',
      policy_hash: 'h1',
      action_hash: 'a1',
      before_state_hash: null,
      after_state_hash: null,
      signoff_required: true,
      receipt_status: 'pending_signoff',
      expires_at: new Date(Date.now() + 100_000).toISOString(),
    };
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: baseState, created_at: '2026-04-26T00:00:00Z' },
      { event_type: 'guard.signoff.requested', actor_id: 'user_1', after_state: { signoff_id: 'sig_1', approver_id: 'user_2' }, created_at: '2026-04-26T00:00:30Z' },
      { event_type: 'guard.signoff.approved', actor_id: 'user_2', after_state: { signoff_id: 'sig_1', approver_id: 'user_2' }, created_at: '2026-04-26T00:01:00Z' },
    ];
    const read = async (authorityRows) => {
      mockGetGuardedClient.mockReturnValue(makeSupabase({
        audit_events: { resolve: { data: events, error: null } },
        authorities: { resolve: { data: authorityRows, error: null } },
      }));
      const res = await readReceipt(req(), {
        params: Promise.resolve({ receiptId: 'tr_' + 'a'.repeat(32) }),
      });
      expect(res.status).toBe(200);
      return res.json();
    };

    const body = await read([{ authority_id: 'auth_1', status: 'active', subject_ref: 'user_2', role: null }]);
    expect(body.receipt_status).toBe('approved_pending_consume');
    expect(body.timeline_event_count).toBe(3);
    expect(body).toMatchObject({ approvals_required: 1, approvals_counted: 1, approval_refusal: null });

    // Consume refuses an approver without authority, so the status is not "approved".
    expect(await read([])).toMatchObject({
      receipt_status: 'pending_signoff',
      approvals_required: 1,
      approvals_counted: 0,
      approval_refusal: 'authority_invalid',
    });
  });

  it('hides a receipt from a same-organization peer without receipt.read', async () => {
    authedAs('user_peer', { permissions: ['read', 'write'] });
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: {
        resolve: {
          data: [{
            event_type: 'guard.trust_receipt.created',
            actor_id: 'user_owner',
            after_state: {
              organization_id: 'org_1',
              action_type: 'benefit_bank_account_change',
              action_hash: 'a1',
              expires_at: new Date(Date.now() + 100_000).toISOString(),
              receipt_status: 'pending_signoff',
            },
            created_at: '2026-07-18T00:00:00Z',
          }],
          error: null,
        },
      },
    }));

    const res = await readReceipt(req(), {
      params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }),
    });

    expect(res.status).toBe(404);
    expect((await res.json()).type).toContain('receipt_not_found');
  });

  it('allows a same-organization peer with receipt.read to read the receipt', async () => {
    authedAs('user_reader', { permissions: ['receipt.read'] });
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: {
        resolve: {
          data: [{
            event_type: 'guard.trust_receipt.created',
            actor_id: 'user_owner',
            after_state: {
              organization_id: 'org_1',
              action_type: 'benefit_bank_account_change',
              action_hash: 'a1',
              expires_at: new Date(Date.now() + 100_000).toISOString(),
              receipt_status: 'pending_signoff',
            },
            created_at: '2026-07-18T00:00:00Z',
          }],
          error: null,
        },
      },
    }));

    const res = await readReceipt(req(), {
      params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }),
    });

    expect(res.status).toBe(200);
  });

  it('never replays a historical observe receipt as consumed authority', async () => {
    authedAs('user_owner');
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: [
        {
          event_type: 'guard.trust_receipt.created', actor_id: 'user_owner',
          after_state: {
            organization_id: 'org_1', decision: 'observe', observed_decision: 'deny',
            enforcement_mode: 'observe', receipt_status: 'issued',
          },
          created_at: '2026-08-26T00:00:00Z',
        },
        { event_type: 'guard.trust_receipt.consumed', after_state: {}, created_at: '2026-08-26T00:01:00Z' },
      ], error: null } },
    }));

    const res = await readReceipt(req(), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(200);
    expect((await res.json()).receipt_status).toBe('denied');
  });

  it('lets a least-privilege Cloud receipt.read key read a same-tenant receipt', async () => {
    mockAuthenticateCloudRequest.mockResolvedValue({
      tenantId: 'org_1', environment: 'production', permissions: ['receipt.read'], keyId: 'key-reader',
    });
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: [{
        event_type: 'guard.trust_receipt.created',
        actor_id: 'user_owner',
        after_state: {
          organization_id: 'org_1', action_type: 'deploy_production', action_hash: 'a1',
          expires_at: new Date(Date.now() + 100_000).toISOString(), receipt_status: 'pending_signoff',
        },
        created_at: '2026-08-26T00:00:00Z',
      }], error: null } },
    }));

    const res = await readReceipt(req({}, 'ept_live_reader'), {
      params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }),
    });

    expect(res.status).toBe(200);
  });
});

// ─── POST /api/v1/trust-receipts/:id/consume ─────────────────────────────

describe('POST /api/v1/trust-receipts/:id/consume', () => {
  function setupConsume(events, authorityRows = [], credentialRows = [], {
    authorityError = null,
    credentialError = null,
    consumeError = null,
  } = {}) {
    const scopedEvents = events.map((e) => {
      if (e.event_type !== 'guard.trust_receipt.created') return e;
      return {
        actor_id: 'user_1',
        ...e,
        after_state: {
          organization_id: 'org_1',
          ...(e.after_state || {}),
        },
      };
    });
    const client = makeSupabase({
      audit_events: { resolve: { data: scopedEvents, error: null } },
      authorities: { resolve: { data: authorityRows, error: authorityError } },
      approver_credentials: { resolve: { data: credentialRows, error: credentialError } },
    });
    client.rpc.mockResolvedValue({
      data: consumeError ? null : { consumed_at: new Date().toISOString() },
      error: consumeError,
    });
    mockGetGuardedClient.mockReturnValue(client);
    return client;
  }

  function genericQuorumFixture({
    credentialOverrides = {},
    authorityOverrides = {},
    authorityRows,
  } = {}) {
    const approverId = 'ap_controller';
    const { approvedAfterState, credentialRow } = makeClassASignoffEvidence({
      approverId,
      actionHash: 'a',
    });
    return {
      events: [
        {
          event_type: 'guard.trust_receipt.created',
          actor_id: 'user_1',
          after_state: {
            organization_id: 'org_1',
            action_type: 'deploy_production',
            action_hash: 'a',
            expires_at: new Date(Date.now() + 1e6).toISOString(),
            signoff_required: false,
            quorum_policy: {
              mode: 'threshold',
              required: 1,
              approvers: [{ role: 'controller', approver: approverId }],
            },
          },
        },
        {
          event_type: 'guard.signoff.requested',
          actor_id: 'user_1',
          after_state: {
            signoff_id: 'sig_1',
            initiator_id: 'user_1',
            quorum: { role: 'controller', approver_id: approverId },
            action_hash: 'a',
            expires_at: new Date(Date.now() + 1e6).toISOString(),
          },
        },
        {
          event_type: 'guard.signoff.approved',
          actor_id: approverId,
          after_state: approvedAfterState,
        },
      ],
      credentialRows: [{ ...credentialRow, ...credentialOverrides }],
      authorityRows: authorityRows ?? [{
        authority_id: 'auth_quorum_controller',
        organization_id: 'org_1',
        subject_type: 'human_approver',
        subject_ref: approverId,
        role: 'controller',
        assurance_class: 'A',
        action_scopes: null,
        status: 'active',
        valid_from: '2020-01-01T00:00:00.000Z',
        valid_to: '2999-01-01T00:00:00.000Z',
        revoked_at: null,
        ...authorityOverrides,
      }],
    };
  }

  it('consumes a generic quorum with a live same-org Class-A credential and current roster authority', async () => {
    authedAs('user_1');
    const fixture = genericQuorumFixture();
    setupConsume(fixture.events, fixture.authorityRows, fixture.credentialRows);

    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(res.status).toBe(200);
  });

  it.each([
    ['another organization', { organization_id: 'org_other' }],
    ['another approver', { approver_id: 'ap_attacker' }],
    ['a non-Class-A key', { key_class: 'C' }],
    ['a not-yet-valid key', { valid_from: '2999-01-01T00:00:00.000Z' }],
    ['an expired key', { valid_to: '2020-01-01T00:00:00.000Z' }],
    ['a revoked key', { revoked_at: '2026-07-19T00:00:00.000Z' }],
  ])('does not count a generic quorum credential from %s', async (_case, credentialOverrides) => {
    authedAs('user_1');
    const fixture = genericQuorumFixture({ credentialOverrides });
    setupConsume(fixture.events, fixture.authorityRows, fixture.credentialRows);

    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(res.status).toBe(403);
    expect((await res.json()).type).toContain('quorum_not_satisfied');
  });

  it.each([
    ['no authority', { authorityRows: [] }],
    ['the wrong roster role', { authorityOverrides: { role: 'auditor' } }],
    ['a future authority', { authorityOverrides: { valid_from: '2999-01-01T00:00:00.000Z' } }],
    ['an expired authority', { authorityOverrides: { valid_to: '2020-01-01T00:00:00.000Z' } }],
    ['a revoked authority', { authorityOverrides: { revoked_at: '2026-07-19T00:00:00.000Z' } }],
    ['an authority outside the action scope', { authorityOverrides: { action_scopes: ['other_action'] } }],
  ])('does not count a generic quorum approver with %s', async (_case, fixtureOptions) => {
    authedAs('user_1');
    const fixture = genericQuorumFixture(fixtureOptions);
    setupConsume(fixture.events, fixture.authorityRows, fixture.credentialRows);

    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(res.status).toBe(403);
    expect((await res.json()).type).toContain('quorum_not_satisfied');
  });

  it.each([
    ['credential', { credentialError: { code: '08006', message: 'credential store unavailable' } }, 'quorum_credential_unavailable'],
    ['authority', { authorityError: { code: '08006', message: 'authority store unavailable' } }, 'quorum_authority_unavailable'],
  ])('fails closed when the generic quorum %s store errors', async (_store, errors, expectedType) => {
    authedAs('user_1');
    const fixture = genericQuorumFixture();
    setupConsume(fixture.events, fixture.authorityRows, fixture.credentialRows, errors);

    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(res.status).toBe(503);
    expect((await res.json()).type).toContain(expectedType);
  });

  it('selects actor_id so creator-bound consume receives the creator identity', async () => {
    authedAs({ entity_id: 'user_1' });
    const events = [
      {
        event_type: 'guard.trust_receipt.created',
        actor_id: 'user_1',
        after_state: {
          organization_id: 'org_1',
          action_hash: 'a',
          expires_at: new Date(Date.now() + 1e6).toISOString(),
          signoff_required: false,
        },
        created_at: '2026-04-26T00:00:00Z',
      },
    ];
    const { client, selectAuditEvents } = makeProjectionAwareAuditSupabase(events);
    mockGetGuardedClient.mockReturnValue(client);

    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(selectAuditEvents).toHaveBeenCalledWith('event_type, actor_id, after_state, created_at');
    expect(res.status).toBe(200);
  });

  it('blocks same-organization peer consumption without receipt.consume', async () => {
    authedAs('user_peer', { permissions: ['read', 'write'] });
    setupConsume([{
      event_type: 'guard.trust_receipt.created',
      actor_id: 'user_owner',
      after_state: {
        organization_id: 'org_1',
        action_hash: 'a',
        expires_at: new Date(Date.now() + 1e6).toISOString(),
        signoff_required: false,
      },
    }]);

    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(res.status).toBe(404);
    expect((await res.json()).type).toContain('receipt_not_found');
  });

  it('allows same-organization peer consumption with receipt.consume', async () => {
    authedAs('user_executor', { permissions: ['receipt.consume'] });
    setupConsume([{
      event_type: 'guard.trust_receipt.created',
      actor_id: 'user_owner',
      after_state: {
        organization_id: 'org_1',
        action_hash: 'a',
        expires_at: new Date(Date.now() + 1e6).toISOString(),
        signoff_required: false,
      },
    }]);

    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(res.status).toBe(200);
  });

  it('lets a least-privilege Cloud receipt.consume key consume a same-tenant receipt', async () => {
    mockAuthenticateCloudRequest.mockResolvedValue({
      tenantId: 'org_1', environment: 'production', permissions: ['receipt.consume'], keyId: 'key-consumer',
    });
    setupConsume([{
      event_type: 'guard.trust_receipt.created',
      actor_id: 'user_owner',
      after_state: {
        organization_id: 'org_1', action_type: 'deploy_production', action_hash: 'a',
        expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: false,
      },
    }]);

    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }, 'ept_live_consumer'),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(res.status).toBe(200);
  });

  it('hides another Cloud key payment receipt from approval consumption', async () => {
    mockAuthenticateCloudRequest.mockResolvedValue({
      tenantId: 'org_1',
      environment: 'production',
      permissions: ['approval_request'],
      keyId: 'key-attacker',
    });
    setupConsume([{
      event_type: 'guard.trust_receipt.created',
      actor_id: 'ep:cloud-key:key-owner',
      after_state: {
        organization_id: 'org_1',
        action_type: 'large_payment_release',
        action_hash: 'a',
        expires_at: new Date(Date.now() + 1e6).toISOString(),
        signoff_required: false,
      },
    }]);

    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }, 'ept_live_attacker'),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(res.status).toBe(404);
    expect((await res.json()).type).toContain('receipt_not_found');
  });

  it('returns 400 when action_hash missing', async () => {
    authedAs('user_1');
    const res = await consumeReceipt(req({ executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(400);
  });

  it('returns 400 when receipt_id is malformed', async () => {
    authedAs('user_1');
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: 'tr_x' }) });
    expect(res.status).toBe(400);
    expect((await res.json()).type).toContain('invalid_receipt_id');
  });

  it('returns 404 when no events exist', async () => {
    authedAs('user_1');
    setupConsume([]);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(404);
  });

  it('returns 409 when receipt already consumed', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', after_state: { action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: false } },
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(409);
  });

  it('returns 410 when receipt expired', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', after_state: { action_hash: 'a', expires_at: new Date(Date.now() - 1e6).toISOString(), signoff_required: false } },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(410);
  });

  it('fails closed when receipt expiry is missing or malformed', async () => {
    authedAs('user_1');
    for (const expires_at of [undefined, 'not-a-timestamp']) {
      setupConsume([{
        event_type: 'guard.trust_receipt.created',
        after_state: {
          action_hash: 'a',
          expires_at,
          signoff_required: false,
        },
      }]);
      const res = await consumeReceipt(
        req({ action_hash: 'a', executing_system: 'sys' }),
        { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
      );
      expect(res.status).toBe(410);
    }
  });

  it('refuses generic consumption of a policy-rollout receipt', async () => {
    authedAs('user_1');
    setupConsume([{
      event_type: 'guard.trust_receipt.created',
      actor_id: 'user_1',
      after_state: {
        action_type: 'policy_rollout',
        action_hash: 'a',
        expires_at: new Date(Date.now() + 1e6).toISOString(),
        signoff_required: true,
      },
    }]);
    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );
    expect(res.status).toBe(409);
    expect((await res.json()).type).toContain('policy_rollout_activation_required');
  });

  it('returns 409 on action_hash mismatch', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', after_state: { action_hash: 'real_a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: false } },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'tampered', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(409);
  });

  it('returns 404 when an unbound non-creator tries to consume another org receipt', async () => {
    authedAs({ entity_id: 'attacker_unbound' });
    const events = [
      {
        event_type: 'guard.trust_receipt.created',
        actor_id: 'victim_creator',
        after_state: {
          organization_id: 'org_victim',
          action_hash: 'a',
          expires_at: new Date(Date.now() + 1e6).toISOString(),
          signoff_required: false,
        },
      },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(404);
  });

  it('returns 404 when an org-bound caller tries to consume another org receipt', async () => {
    authedAs({ entity_id: 'user_2', organization_id: 'org_2' });
    const events = [
      {
        event_type: 'guard.trust_receipt.created',
        actor_id: 'victim_creator',
        after_state: {
          organization_id: 'org_1',
          action_hash: 'a',
          expires_at: new Date(Date.now() + 1e6).toISOString(),
          signoff_required: false,
        },
      },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(404);
  });

  it('returns 403 when signoff_required=true but no approval recorded', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: true } },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(403);
  });

  it('returns 403 when a loose approval is not tied to a creator-bound signoff request', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: true } },
      { event_type: 'guard.signoff.requested', actor_id: 'attacker', after_state: { signoff_id: 'sig_attacker', initiator_id: 'attacker', approver_id: 'attacker_approver', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString() } },
      { event_type: 'guard.signoff.approved', actor_id: 'attacker_approver', after_state: { signoff_id: 'sig_attacker', approver_id: 'attacker_approver' } },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(403);
  });

  it('returns 403 when approval approver does not match the requested approver', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: true } },
      { event_type: 'guard.signoff.requested', actor_id: 'user_1', after_state: { signoff_id: 'sig_1', initiator_id: 'user_1', approver_id: 'expected_approver', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString() } },
      { event_type: 'guard.signoff.approved', actor_id: 'wrong_approver', after_state: { signoff_id: 'sig_1', approver_id: 'wrong_approver' } },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(403);
  });

  it('returns 403 when signoff was rejected', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: true } },
      { event_type: 'guard.signoff.approved', after_state: { signoff_id: 'sig_1' } },
      { event_type: 'guard.signoff.rejected', after_state: { signoff_id: 'sig_2' } },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(403);
  });

  it('returns 403 when a Class-A receipt has only a Class-C approval', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { organization_id: 'org_1', action_type: 'deploy_production', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: true, required_assurance: 'A' } },
      { event_type: 'guard.signoff.requested', actor_id: 'user_1', after_state: { signoff_id: 'sig_1', initiator_id: 'user_1', approver_id: 'ap_controller', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), required_assurance: 'A' } },
      { event_type: 'guard.signoff.approved', actor_id: 'ap_controller', after_state: { signoff_id: 'sig_1', approver_id: 'ap_controller', key_class: 'C' } },
    ];
    setupConsume(events, [{ authority_id: 'auth_1', status: 'active', subject_ref: 'ap_controller', role: null, assurance_class: 'A' }]);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(403);
    expect((await res.json()).type).toContain('insufficient_assurance');
  });

  it('returns 403 when an approved signoff has no active authority record', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { organization_id: 'org_1', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: true } },
      { event_type: 'guard.signoff.requested', actor_id: 'user_1', after_state: { signoff_id: 'sig_1', initiator_id: 'user_1', approver_id: 'ap_controller', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString() } },
      { event_type: 'guard.signoff.approved', actor_id: 'ap_controller', after_state: { signoff_id: 'sig_1', approver_id: 'ap_controller', key_class: 'C' } },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(403);
    expect((await res.json()).type).toContain('authority_invalid');
  });

  it('keeps legacy non-rollout Class-A authority valid without action_scopes', async () => {
    authedAs('user_1');
    // A genuine user-verified (UV) WebAuthn assertion bound to action_hash 'a'.
    const { approvedAfterState, credentialRow } = makeClassASignoffEvidence({ actionHash: 'a', flags: 0x05 });
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { organization_id: 'org_1', action_type: 'deploy_production', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: true, required_assurance: 'A' } },
      { event_type: 'guard.signoff.requested', actor_id: 'user_1', after_state: { signoff_id: 'sig_1', initiator_id: 'user_1', approver_id: 'ap_controller', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), required_assurance: 'A' } },
      { event_type: 'guard.signoff.approved', actor_id: 'ap_controller', after_state: approvedAfterState },
    ];
    setupConsume(events, [{
      authority_id: 'auth_1',
      status: 'active',
      subject_ref: 'ap_controller',
      role: null,
      assurance_class: 'A',
      // Migration 119 created these grants before action_scopes existed.
      // Only policy_rollout requires an explicit scoped authority in this
      // release; legacy Class-A actions must remain usable.
      action_scopes: null,
      valid_from: '2020-01-01T00:00:00.000Z',
      valid_to: '2999-01-01T00:00:00.000Z',
      revoked_at: null,
    }], [credentialRow]);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(200);
  });

  it.each([
    ['another approver', { approver_id: 'ap_attacker' }],
    ['a non-Class-A key', { key_class: 'C' }],
    ['a future key', { valid_from: '2999-01-01T00:00:00.000Z' }],
    ['an expired key', { valid_to: '2020-01-01T00:00:00.000Z' }],
  ])('rejects a generic single Class-A signoff backed by %s', async (_case, override) => {
    authedAs('user_1');
    const { approvedAfterState, credentialRow } = makeClassASignoffEvidence({
      actionHash: 'a',
      flags: 0x05,
    });
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { organization_id: 'org_1', action_type: 'deploy_production', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: true, required_assurance: 'A' } },
      { event_type: 'guard.signoff.requested', actor_id: 'user_1', after_state: { signoff_id: 'sig_1', initiator_id: 'user_1', approver_id: 'ap_controller', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), required_assurance: 'A' } },
      { event_type: 'guard.signoff.approved', actor_id: 'ap_controller', after_state: approvedAfterState },
    ];
    setupConsume(events, [{
      authority_id: 'auth_1',
      status: 'active',
      subject_ref: 'ap_controller',
      role: null,
      assurance_class: 'A',
      valid_from: '2020-01-01T00:00:00.000Z',
      valid_to: '2999-01-01T00:00:00.000Z',
      revoked_at: null,
    }], [{ ...credentialRow, ...override }]);
    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'sys' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );
    expect(res.status).toBe(403);
    expect((await res.json()).type).toContain('credential_invalid');
  });

  it('refuses consume when a Class-A label lacks a real UV signal (assertion present but UV flag unset)', async () => {
    authedAs('user_1');
    // Same enrolled key + action binding, but the authenticator asserted user
    // PRESENCE only (0x01), NOT user verification. The label says key_class:'A'
    // but the real signal is absent — consume must fail closed.
    const { approvedAfterState, credentialRow } = makeClassASignoffEvidence({ actionHash: 'a', flags: 0x01 });
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { organization_id: 'org_1', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: true, required_assurance: 'A' } },
      { event_type: 'guard.signoff.requested', actor_id: 'user_1', after_state: { signoff_id: 'sig_1', initiator_id: 'user_1', approver_id: 'ap_controller', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), required_assurance: 'A' } },
      { event_type: 'guard.signoff.approved', actor_id: 'ap_controller', after_state: approvedAfterState },
    ];
    setupConsume(events, [{
      authority_id: 'auth_1', status: 'active', subject_ref: 'ap_controller', role: null,
      assurance_class: 'A', valid_from: '2020-01-01T00:00:00.000Z', valid_to: '2999-01-01T00:00:00.000Z', revoked_at: null,
    }], [credentialRow]);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(403);
    expect((await res.json()).type).toContain('insufficient_assurance');
  });

  it('refuses consume when a Class-A label has NO stored assertion evidence', async () => {
    authedAs('user_1');
    // The pre-hardening shape: a bare key_class:'A' label with no signed context
    // or WebAuthn assertion. The label alone is an assumption, not a signal.
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { organization_id: 'org_1', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: true, required_assurance: 'A' } },
      { event_type: 'guard.signoff.requested', actor_id: 'user_1', after_state: { signoff_id: 'sig_1', initiator_id: 'user_1', approver_id: 'ap_controller', action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), required_assurance: 'A' } },
      { event_type: 'guard.signoff.approved', actor_id: 'ap_controller', after_state: { signoff_id: 'sig_1', approver_id: 'ap_controller', key_class: 'A' } },
    ];
    setupConsume(events, [{
      authority_id: 'auth_1', status: 'active', subject_ref: 'ap_controller', role: null,
      assurance_class: 'A', valid_from: '2020-01-01T00:00:00.000Z', valid_to: '2999-01-01T00:00:00.000Z', revoked_at: null,
    }]);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(403);
    expect((await res.json()).type).toContain('insufficient_assurance');
  });

  it('does not treat an unbound quorum rejection as the receipt rejection', async () => {
    authedAs('user_1');
    const events = [
      {
        event_type: 'guard.trust_receipt.created',
        actor_id: 'user_1',
        after_state: {
          action_hash: 'a',
          expires_at: new Date(Date.now() + 1e6).toISOString(),
          signoff_required: false,
          quorum_policy: {
            mode: 'threshold',
            required: 1,
            approvers: [{ role: 'controller', approver: 'real_approver' }],
          },
        },
      },
      {
        event_type: 'guard.signoff.requested',
        actor_id: 'attacker',
        after_state: {
          signoff_id: 'sig_attacker',
          initiator_id: 'attacker',
          quorum: { role: 'controller', approver_id: 'attacker_approver' },
          action_hash: 'a',
          expires_at: new Date(Date.now() + 1e6).toISOString(),
        },
      },
      {
        event_type: 'guard.signoff.rejected',
        actor_id: 'attacker_approver',
        after_state: { signoff_id: 'sig_attacker', approver_id: 'attacker_approver' },
      },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'sys' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    const body = await res.json();
    expect(res.status).toBe(403);
    expect(body.type).toContain('quorum_not_satisfied');
  });

  it('records consume on happy path', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', after_state: { action_hash: 'a', expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: false } },
    ];
    setupConsume(events);
    const res = await consumeReceipt(req({ action_hash: 'a', executing_system: 'benefits_core' }), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe('consumed');
    expect(body.consumed_by_system).toBe('benefits_core');
  });

  it('never converts an observe-mode receipt into an authorization consume record', async () => {
    authedAs('user_1');
    const client = setupConsume([{
      event_type: 'guard.trust_receipt.created',
      actor_id: 'user_1',
      after_state: {
        action_hash: 'a',
        expires_at: new Date(Date.now() + 1e6).toISOString(),
        signoff_required: false,
        decision: 'observe',
        observed_decision: 'deny',
        enforcement_mode: 'observe',
      },
    }]);

    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'benefits_core' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(res.status).toBe(409);
    expect((await res.json()).type).toContain('observe_receipt_not_authority');
    expect(client.rpc).not.toHaveBeenCalled();
  });

  it.each([
    ['23505', 'trust_receipt_already_consumed', 409, 'receipt_already_consumed'],
    ['28000', 'trust_receipt_expired', 410, 'receipt_expired'],
    ['28000', 'trust_receipt_signoff_rejected', 403, 'signoff_rejected'],
    ['28000', 'trust_receipt_registry_facts_invalid', 403, 'registry_facts_changed'],
  ])('maps atomic consume RPC error %s/%s', async (code, message, status, type) => {
    authedAs('user_1');
    setupConsume(
      [{
        event_type: 'guard.trust_receipt.created',
        after_state: {
          action_type: 'deploy_production',
          action_hash: 'a',
          expires_at: new Date(Date.now() + 1e6).toISOString(),
          signoff_required: false,
        },
      }],
      [],
      [],
      { consumeError: { code, message } },
    );
    const res = await consumeReceipt(
      req({ action_hash: 'a', executing_system: 'benefits_core' }),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );
    expect(res.status).toBe(status);
    expect((await res.json()).type).toContain(type);
  });
});

// ─── GET /api/v1/trust-receipts/:id/evidence ─────────────────────────────

describe('GET /api/v1/trust-receipts/:id/evidence', () => {
  it('returns full evidence packet shape on happy path', async () => {
    authedAs('user_1');
    const events = [
      {
        event_type: 'guard.trust_receipt.created',
        actor_id: 'user_1',
        actor_type: 'principal',
        action: 'create',
        before_state: null,
        after_state: {
          organization_id: 'org_1',
          action_type: 'benefit_bank_account_change',
          decision: 'allow_with_signoff',
          enforcement_mode: 'enforce',
          policy_id: 'p1',
          policy_hash: 'h1',
          action_hash: 'a1',
          before_state_hash: 'b1',
          after_state_hash: 'b2',
          signoff_required: true,
          expires_at: new Date(Date.now() + 1e6).toISOString(),
          receipt_status: 'pending_signoff',
        },
        created_at: '2026-04-26T00:00:00Z',
      },
      { event_type: 'guard.signoff.requested', actor_id: 'user_1', after_state: { signoff_id: 'sig_1' }, created_at: '2026-04-26T00:00:30Z' },
      { event_type: 'guard.signoff.approved', actor_id: 'user_2', after_state: { signoff_id: 'sig_1' }, created_at: '2026-04-26T00:01:00Z' },
      { event_type: 'guard.trust_receipt.consumed', actor_id: 'user_1', after_state: { consumed_at: '2026-04-26T00:02:00Z', consumed_by_system: 'benefits_core', execution_reference_id: 'exec_1' }, created_at: '2026-04-26T00:02:00Z' },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));
    const res = await readEvidence(req(), { params: Promise.resolve({ receiptId: 'tr_x' }) });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.actor.id).toBe('user_1');
    expect(body.signoff.required).toBe(true);
    expect(body.signoff.approver_id).toBe('user_2');
    expect(body.consume.consumed_by_system).toBe('benefits_core');
    expect(body.timeline.length).toBe(4);
    expect(body.schema_version).toBe('ep-guard-evidence-v1');
  });

  it('does not sign an observed hard deny as authorized even with a historical consume event', async () => {
    authedAs('user_1');
    const canonicalAction = {
      organization_id: 'org_1', actor_id: 'user_1', action_type: 'deploy_production',
      target_resource_id: 'prod', nonce: 'n', requested_at: '2026-04-26T00:00:00Z',
    };
    const events = [
      {
        event_type: 'guard.trust_receipt.created', actor_id: 'user_1', actor_type: 'principal',
        action: 'create', before_state: null, created_at: '2026-04-26T00:00:00Z',
        after_state: {
          organization_id: 'org_1', action_type: 'deploy_production', decision: 'observe',
          observed_decision: 'deny', enforcement_mode: 'observe', policy_id: 'p1', policy_hash: 'h1',
          action_hash: 'a1', signoff_required: false, receipt_status: 'issued',
          expires_at: new Date(Date.now() + 1e6).toISOString(), canonical_action: canonicalAction,
        },
      },
      {
        event_type: 'guard.trust_receipt.consumed', actor_id: 'user_1', created_at: '2026-04-26T00:01:00Z',
        after_state: { consumed_at: '2026-04-26T00:01:00Z', consumed_by_system: 'legacy' },
      },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));

    const res = await readEvidence(req(), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.signed).toBe(false);
    expect(body.document).toBeNull();
    expect(body.policy).toMatchObject({ decision: 'observe', observed_decision: 'deny' });
  });

  it('does not mint portable authority evidence for an unused approval after receipt expiry', async () => {
    authedAs('user_1');
    const issuedAt = new Date(Date.now() - 60_000).toISOString();
    const approvedAt = new Date(Date.now() - 30_000).toISOString();
    const expiresAt = new Date(Date.now() - 10_000).toISOString();
    const canonicalAction = {
      organization_id: 'org_1',
      actor_id: 'user_1',
      action_type: 'deploy_production',
      target_resource_id: 'prod',
      nonce: 'expired-approval',
      expires_at: expiresAt,
      requested_at: issuedAt,
    };
    const events = [
      {
        event_type: 'guard.trust_receipt.created',
        actor_id: 'user_1',
        actor_type: 'principal',
        action: 'create',
        before_state: null,
        created_at: issuedAt,
        after_state: {
          organization_id: 'org_1',
          action_type: 'deploy_production',
          decision: 'allow_with_signoff',
          enforcement_mode: 'enforce',
          policy_id: 'p1',
          policy_hash: 'h1',
          action_hash: 'a1',
          signoff_required: true,
          receipt_status: 'pending_signoff',
          expires_at: expiresAt,
          canonical_action: canonicalAction,
        },
      },
      {
        event_type: 'guard.signoff.requested',
        actor_id: 'user_1',
        after_state: { signoff_id: 'sig_expired' },
        created_at: issuedAt,
      },
      {
        event_type: 'guard.signoff.approved',
        actor_id: 'user_2',
        after_state: {
          signoff_id: 'sig_expired',
          approver_id: 'user_2',
          decided_at: approvedAt,
          key_class: 'C',
        },
        created_at: approvedAt,
      },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));

    const res = await readEvidence(req(), { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) });
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.signed).toBe(false);
    expect(body.document).toBeNull();
    expect(body.public_key).toBeNull();
  });

  it('hides evidence from a same-organization peer without receipt.evidence', async () => {
    authedAs('user_peer', { permissions: ['read', 'write'] });
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: {
        resolve: {
          data: [{
            event_type: 'guard.trust_receipt.created',
            actor_id: 'user_owner',
            actor_type: 'principal',
            action: 'create',
            before_state: null,
            after_state: {
              organization_id: 'org_1',
              action_type: 'benefit_bank_account_change',
              action_hash: 'a1',
              expires_at: new Date(Date.now() + 1e6).toISOString(),
              signoff_required: true,
            },
            created_at: '2026-07-18T00:00:00Z',
          }],
          error: null,
        },
      },
    }));

    const res = await readEvidence(req(), {
      params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }),
    });

    expect(res.status).toBe(404);
    expect((await res.json()).type).toContain('receipt_not_found');
  });

  it('allows a same-organization peer with receipt.evidence to export evidence', async () => {
    authedAs('user_auditor', { permissions: ['receipt.evidence'] });
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: {
        resolve: {
          data: [{
            event_type: 'guard.trust_receipt.created',
            actor_id: 'user_owner',
            actor_type: 'principal',
            action: 'create',
            before_state: null,
            after_state: {
              organization_id: 'org_1',
              action_type: 'benefit_bank_account_change',
              action_hash: 'a1',
              expires_at: new Date(Date.now() + 1e6).toISOString(),
              signoff_required: false,
            },
            created_at: '2026-07-18T00:00:00Z',
          }],
          error: null,
        },
      },
    }));

    const res = await readEvidence(req(), {
      params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }),
    });

    expect(res.status).toBe(200);
  });

  it('lets a least-privilege Cloud receipt.evidence key export same-tenant evidence', async () => {
    mockAuthenticateCloudRequest.mockResolvedValue({
      tenantId: 'org_1', environment: 'production', permissions: ['receipt.evidence'], keyId: 'key-auditor',
    });
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: [{
        event_type: 'guard.trust_receipt.created', actor_id: 'user_owner', actor_type: 'principal',
        action: 'create', before_state: null, created_at: '2026-08-26T00:00:00Z',
        after_state: {
          organization_id: 'org_1', action_type: 'deploy_production', action_hash: 'a1',
          expires_at: new Date(Date.now() + 1e6).toISOString(), signoff_required: false,
        },
      }], error: null } },
    }));

    const res = await readEvidence(req({}, 'ept_live_evidence'), {
      params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }),
    });

    expect(res.status).toBe(200);
  });

  it('hides another Cloud key payment receipt from evidence export', async () => {
    mockAuthenticateCloudRequest.mockResolvedValue({
      tenantId: 'org_1',
      environment: 'production',
      permissions: ['approval_request'],
      keyId: 'key-attacker',
    });
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: {
        resolve: {
          data: [{
            event_type: 'guard.trust_receipt.created',
            actor_id: 'ep:cloud-key:key-owner',
            actor_type: 'principal',
            action: 'create',
            before_state: null,
            after_state: {
              organization_id: 'org_1',
              action_type: 'large_payment_release',
              action_hash: 'a',
              expires_at: new Date(Date.now() + 1e6).toISOString(),
              signoff_required: true,
            },
            created_at: '2026-07-19T20:00:00.000Z',
          }],
          error: null,
        },
      },
    }));

    const res = await readEvidence(
      req({}, 'ept_live_attacker'),
      { params: Promise.resolve({ receiptId: VALID_RECEIPT_ID }) },
    );

    expect(res.status).toBe(404);
    expect((await res.json()).type).toContain('receipt_not_found');
  });

  it('exports a bound Class-A denial as portable EP-SIGNOFF-v1 evidence', async () => {
    authedAs('user_1');
    const context = {
      ep_version: '1.0',
      context_type: 'ep.signoff.v1',
      action_hash: 'a1',
      initiator: 'user_1',
      approver: 'user_2',
      nonce: 'sig_1',
      issued_at: '2026-04-26T00:00:30Z',
      expires_at: '2026-04-26T00:05:30Z',
      decision: 'denied',
    };
    const contextHash = crypto.createHash('sha256').update(canonForTest(context), 'utf8').digest('hex');
    const events = [
      {
        event_type: 'guard.trust_receipt.created',
        actor_id: 'user_1',
        actor_type: 'principal',
        after_state: {
          organization_id: 'org_1',
          action_type: 'benefit_bank_account_change',
          decision: 'allow_with_signoff',
          action_hash: 'a1',
          signoff_required: true,
          expires_at: '2026-04-26T00:10:00Z',
        },
        created_at: '2026-04-26T00:00:00Z',
      },
      {
        event_type: 'guard.signoff.requested',
        actor_id: 'user_1',
        after_state: { signoff_id: 'sig_1', approver_id: 'user_2' },
        created_at: '2026-04-26T00:00:20Z',
      },
      {
        event_type: 'guard.signoff.rejected',
        actor_id: 'user_2',
        after_state: {
          signoff_id: 'sig_1',
          approver_id: 'user_2',
          approved_action_hash: 'a1',
          decided_at: '2026-04-26T00:01:00Z',
          key_class: 'A',
          context,
          context_hash: contextHash,
          webauthn: {
            credential_id: 'cred_user_2',
            authenticator_data: 'auth-data',
            client_data_json: 'client-data',
            signature: 'signature',
          },
        },
        created_at: '2026-04-26T00:01:00Z',
      },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));

    const res = await readEvidence(req(), { params: Promise.resolve({ receiptId: 'tr_denied' }) });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.signed).toBe(false);
    expect(body.signoff.decision).toBe('denied');
    expect(body.signoff.decision_evidence_signed).toBe(true);
    expect(body.signoff.approver_id).toBe('user_2');
    expect(body.signoff.decision_evidence).toMatchObject({
      decision: 'denied',
      signoff_id: 'sig_1',
      credential_id: 'cred_user_2',
      signoff: { '@type': 'ep.signoff', context: { decision: 'denied' } },
    });
  });

  it('does NOT sign a receipt with no canonical_action (honest fallback, backward compat)', async () => {
    authedAs('user_1');
    const events = [
      {
        event_type: 'guard.trust_receipt.created',
        actor_id: 'user_1',
        actor_type: 'principal',
        after_state: {
          organization_id: 'org_1',
          action_type: 'benefit_bank_account_change',
          decision: 'allow_with_signoff',
          signoff_required: true,
          // No canonical_action — an older receipt. Must not be signed.
          expires_at: new Date(Date.now() + 1e6).toISOString(),
          receipt_status: 'pending_signoff',
        },
        created_at: '2026-04-26T00:00:00Z',
      },
      { event_type: 'guard.signoff.approved', actor_id: 'user_2', after_state: { signoff_id: 'sig_1' }, created_at: '2026-04-26T00:01:00Z' },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));
    const res = await readEvidence(req(), { params: Promise.resolve({ receiptId: 'tr_x' }) });
    const body = await res.json();
    expect(body.signed).toBe(false);
    expect(body.document).toBeNull();
    expect(body.public_key).toBeNull();
    // Unsigned packet still fully present (backward compat).
    expect(body.schema_version).toBe('ep-guard-evidence-v1');
  });

  it('serves a signed EP-RECEIPT-v1 document that verifies offline under @emilia-protocol/verify', async () => {
    authedAs('user_1');
    const canonicalAction = {
      organization_id: 'org_treasury',
      actor_id: 'user_1',
      action_type: 'vendor_bank_account_change',
      target_resource_id: 'vendor:VEND-9821',
      before_state_hash: 'sha256:aaa',
      after_state_hash: 'sha256:bbb',
      policy_id: 'policy_default_vendor_bank_account_change',
      policy_hash: 'sha256:ccc',
      nonce: 'nonce_deadbeef',
      expires_at: new Date(Date.now() + 1e6).toISOString(),
      requested_at: '2026-04-26T00:00:00Z',
    };
    const events = [
      {
        event_type: 'guard.trust_receipt.created',
        actor_id: 'user_1',
        actor_type: 'principal',
        after_state: {
          organization_id: 'org_treasury',
          audience: 'ep:org:org_treasury:production',
          action_type: 'vendor_bank_account_change',
          decision: 'allow_with_signoff',
          enforcement_mode: 'enforce',
          policy_id: 'policy_default_vendor_bank_account_change',
          policy_hash: 'sha256:ccc',
          action_hash: 'sha256:ddd',
          before_state_hash: 'sha256:aaa',
          after_state_hash: 'sha256:bbb',
          signoff_required: true,
          expires_at: canonicalAction.expires_at,
          receipt_status: 'pending_signoff',
          canonical_action: canonicalAction,
        },
        created_at: '2026-04-26T00:00:00Z',
      },
      { event_type: 'guard.signoff.requested', actor_id: 'user_1', after_state: { signoff_id: 'sig_1' }, created_at: '2026-04-26T00:00:30Z' },
      { event_type: 'guard.signoff.approved', actor_id: 'ap_controller_jane', after_state: { signoff_id: 'sig_1', approver_id: 'ap_controller_jane', decided_at: '2026-04-26T00:01:00Z', key_class: 'C' }, created_at: '2026-04-26T00:01:00Z' },
      { event_type: 'guard.trust_receipt.consumed', actor_id: 'user_1', after_state: { consumed_at: '2026-04-26T00:02:00Z', consumed_by_system: 'vendor_master_data_svc', execution_reference_id: 'exec_9' }, created_at: '2026-04-26T00:02:00Z' },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));
    const res = await readEvidence(req(), { params: Promise.resolve({ receiptId: 'tr_signed' }) });
    expect(res.status).toBe(200);
    const body = await res.json();

    // The headline: a signed, offline-verifiable receipt is present.
    expect(body.signed).toBe(true);
    expect(body.document['@version']).toBe('EP-RECEIPT-v1');
    expect(typeof body.public_key).toBe('string');
    expect(body.document.payload.audience).toBe('ep:org:org_treasury:production');
    expect(body.document.payload.claim.canonical_action).toEqual(canonicalAction);
    expect(body.document.payload.authorization.approver_id).toBe('ap_controller_jane');
    expect(body.document.payload.authorization.status).toBe('consumed');

    // ROUND-TRIP: the offline verifier (the EXACT module executor_approval_gate.py's
    // emilia_verify is a port of) accepts the document + public key.
    const { verifyReceipt } = await import('../packages/verify/index.js');
    const result = verifyReceipt(body.document, body.public_key);
    expect(result.valid).toBe(true);
    expect(result.checks.version).toBe(true);
    expect(result.checks.signature).toBe(true);

    // TAMPER: flip a deeply-nested field in the signed payload and the
    // signature MUST break — proving the whole canonical action is bound.
    const tampered = JSON.parse(JSON.stringify(body.document));
    tampered.payload.claim.canonical_action.after_state_hash = 'sha256:tampered';
    expect(verifyReceipt(tampered, body.public_key).valid).toBe(false);
  });
});

// ─── POST /api/v1/signoffs/request ────────────────────────────────────────

describe('POST /api/v1/signoffs/request', () => {
  it('continues the rollout receipt flow with the same authenticated tenant key', async () => {
    mockAuthenticateCloudRequest.mockResolvedValue({
      tenantId: '33333333-3333-4333-8333-333333333333',
      environment: 'production',
      permissions: ['admin'],
      keyId: 'key-abc123',
    });
    const events = [{
      event_type: 'guard.trust_receipt.created',
      actor_id: 'ep:cloud-key:key-abc123',
      after_state: {
        organization_id: '33333333-3333-4333-8333-333333333333',
        action_type: 'policy_rollout',
        signoff_required: true,
        required_assurance: 'A',
        action_hash: 'a',
        expires_at: '2999-01-01T00:00:00.000Z',
      },
      created_at: '2026-07-19T20:00:00.000Z',
    }];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));

    const res = await requestSignoff(req({
      receipt_id: VALID_RECEIPT_ID,
      approver_id: 'approver_1',
    }, 'ept_live_admin'));

    expect(res.status).toBe(201);
    expect(await res.json()).toMatchObject({
      receipt_id: VALID_RECEIPT_ID,
      initiator_id: 'ep:cloud-key:key-abc123',
      approver_id: 'approver_1',
      status: 'pending',
    });
  });

  it('continues a payment approval only for the same approval_request key', async () => {
    mockAuthenticateCloudRequest.mockResolvedValue({
      tenantId: '33333333-3333-4333-8333-333333333333',
      environment: 'production',
      permissions: ['approval_request'],
      keyId: 'key-approval',
    });
    const events = [{
      event_type: 'guard.trust_receipt.created',
      actor_id: 'ep:cloud-key:key-approval',
      after_state: {
        organization_id: '33333333-3333-4333-8333-333333333333',
        action_type: 'large_payment_release',
        signoff_required: true,
        required_assurance: 'A',
        action_hash: 'a',
        expires_at: '2999-01-01T00:00:00.000Z',
      },
      created_at: '2026-07-19T20:00:00.000Z',
    }];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));

    const res = await requestSignoff(req({
      receipt_id: VALID_RECEIPT_ID,
      approver_id: 'approver_1',
    }, 'ept_live_approval'));

    expect(res.status).toBe(201);
    expect(await res.json()).toMatchObject({
      receipt_id: VALID_RECEIPT_ID,
      initiator_id: 'ep:cloud-key:key-approval',
      approver_id: 'approver_1',
      status: 'pending',
    });
  });

  it('binds an approval acquisition to the tenant and the environment of the key that asks', async () => {
    const TENANT = '33333333-3333-4333-8333-333333333333';
    const OTHER = '44444444-4444-4444-8444-444444444444';
    const binding = {
      acquisition_request_id: `apr_${'a'.repeat(32)}`,
      acquisition_request_digest: `sha256:${'4'.repeat(64)}`,
      acquisition_tenant_id: TENANT,
      acquisition_environment: 'production',
    };
    const ask = async ({ key = {}, stored = {}, sent = {} } = {}) => {
      mockAuthenticateCloudRequest.mockResolvedValue({
        tenantId: TENANT, environment: 'production', permissions: ['approval_request'], keyId: 'key-approval', ...key,
      });
      mockGetGuardedClient.mockReturnValue(makeSupabase({
        audit_events: { resolve: { data: [{
          event_type: 'guard.trust_receipt.created',
          actor_id: 'ep:cloud-key:key-approval',
          after_state: {
            organization_id: TENANT, action_type: 'large_payment_release', signoff_required: true, required_assurance: 'A',
            action_hash: 'a', expires_at: '2999-01-01T00:00:00.000Z', ...binding, ...stored,
          },
          created_at: '2026-07-19T20:00:00.000Z',
        }], error: null } },
      }));
      return (await requestSignoff(req({
        receipt_id: VALID_RECEIPT_ID, approver_id: 'approver_1', return_existing: true, ...binding, ...sent,
      }, 'ept_live_approval'))).status;
    };
    expect(await ask()).toBe(201);
    // The record and the request agree with each other, and the key belongs to somebody else.
    expect(await ask({ key: { tenantId: OTHER } })).toBe(409);
    expect(await ask({ key: { environment: 'staging' } })).toBe(409);
    expect(await ask({ sent: { acquisition_tenant_id: OTHER } })).toBe(409);
    expect(await ask({ stored: { organization_id: OTHER, acquisition_tenant_id: OTHER } })).toBe(409);
    expect(await ask({ sent: { acquisition_environment: 'staging' } })).toBe(409);
  });

  it('selects actor_id so creator-bound signoff receives the creator identity', async () => {
    authedAs('user_1');
    const events = [
      {
        event_type: 'guard.trust_receipt.created',
        actor_id: 'user_1',
        after_state: { signoff_required: true, action_hash: 'a', expires_at: '2999-01-01T00:00:00.000Z' },
        created_at: '2026-04-26T00:00:00Z',
      },
    ];
    const { client, selectAuditEvents } = makeProjectionAwareAuditSupabase(events);
    mockGetGuardedClient.mockReturnValue(client);

    const res = await requestSignoff(req({
      receipt_id: 'tr_' + 'a'.repeat(32),
      approver_id: 'user_approver',
    }));

    expect(selectAuditEvents).toHaveBeenCalledWith('event_type, actor_id, after_state, created_at');
    expect(res.status).toBe(201);
  });

  it('returns 400 when receipt_id missing', async () => {
    authedAs('user_1');
    const res = await requestSignoff(req({}));
    expect(res.status).toBe(400);
  });

  it('returns 404 when receipt not found', async () => {
    authedAs('user_1');
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: [], error: null } },
    }));
    const res = await requestSignoff(req({ receipt_id: 'tr_' + 'b'.repeat(32) }));
    expect(res.status).toBe(404);
  });

  it('returns 409 when receipt does not require signoff', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { signoff_required: false, action_hash: 'a', expires_at: '2999-01-01T00:00:00.000Z' } },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));
    const res = await requestSignoff(req({ receipt_id: 'tr_' + 'a'.repeat(32) }));
    expect(res.status).toBe(409);
  });

  it('returns 409 when signoff already requested', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { signoff_required: true, action_hash: 'a', expires_at: '2999-01-01T00:00:00.000Z' } },
      { event_type: 'guard.signoff.requested', after_state: { signoff_id: 'sig_1' } },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));
    const res = await requestSignoff(req({ receipt_id: 'tr_' + 'a'.repeat(32) }));
    expect(res.status).toBe(409);
  });

  it('returns 403 when a different actor requests signoff for someone else’s receipt', async () => {
    authedAs('attacker');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'victim_creator', after_state: { signoff_required: true, action_hash: 'a', expires_at: '2999-01-01T00:00:00.000Z' } },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));
    const res = await requestSignoff(req({ receipt_id: 'tr_' + 'a'.repeat(32), approver_id: 'attacker_approver' }));
    expect(res.status).toBe(403);
  });

  it('returns 400 when single-signoff receipt omits intended approver_id', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { signoff_required: true, action_hash: 'a', expires_at: '2999-01-01T00:00:00.000Z' } },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));
    const res = await requestSignoff(req({ receipt_id: 'tr_' + 'a'.repeat(32) }));
    expect(res.status).toBe(400);
  });

  it('issues signoff_id on happy path', async () => {
    authedAs('user_1');
    const events = [
      { event_type: 'guard.trust_receipt.created', actor_id: 'user_1', after_state: { signoff_required: true, action_hash: 'a', expires_at: '2999-01-01T00:00:00.000Z' } },
    ];
    mockGetGuardedClient.mockReturnValue(makeSupabase({
      audit_events: { resolve: { data: events, error: null } },
    }));
    const res = await requestSignoff(req({ receipt_id: 'tr_' + 'a'.repeat(32), approver_id: 'user_approver', expires_in_minutes: 60 }));
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.signoff_id).toMatch(/^sig_[0-9a-f]{32}$/);
    expect(body.action_hash).toBe('a');
    expect(body.initiator_id).toBe('user_1');
    expect(body.approver_id).toBe('user_approver');
  });
});

// ─── POST /api/v1/signoffs/:id/approve ────────────────────────────────────

describe('POST /api/v1/signoffs/:id/approve', () => {
  function setupSignoffEnv({
    initiator,
    actionHash,
    approver = 'user_approver',
    expiresAt = new Date(Date.now() + 1e6).toISOString(),
    priorDecisions = [],
    insertError = null,
    requiredAssurance = null,
  }) {
    mockGetGuardedClient.mockReturnValue({
      from: vi.fn((table) => {
        if (table === 'audit_events') {
          // Two distinct queries per request, disambiguated by shape:
          //   1. requests listing — .eq(event_type='guard.signoff.requested').limit(1)
          //   2. prior-decisions check — .in('event_type', [approved, rejected])
          // A fresh chain per from() call tracks whether .in() was used, so
          // the resolver returns the right rows regardless of call order.
          const requestsRow = [{ target_id: 'tr_x', actor_id: initiator, after_state: { signoff_id: 'sig_1', initiator_id: initiator, approver_id: approver, action_hash: actionHash, expires_at: expiresAt, required_assurance: requiredAssurance }, created_at: '2026-04-26T00:00:00Z' }];
          let usedIn = false;
          const chain = {
            select: vi.fn().mockReturnThis(),
            eq: vi.fn().mockReturnThis(),
            order: vi.fn().mockReturnThis(),
            limit: vi.fn().mockReturnThis(),
            in: vi.fn(() => { usedIn = true; return chain; }),
            insert: vi.fn().mockResolvedValue({ data: null, error: insertError }),
            then: (resolve) => Promise.resolve({
              data: usedIn ? priorDecisions : requestsRow,
              error: null,
            }).then(resolve),
          };
          return chain;
        }
        return makeChain({ data: null, error: null });
      }),
    });
  }

  it('returns 400 when approved_action_hash missing', async () => {
    authedAs('user_2');
    const res = await approveSignoff(req({}), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(400);
  });

  it('returns 404 when signoff_id is unknown', async () => {
    authedAs('user_2');
    mockGetGuardedClient.mockReturnValue({
      from: vi.fn(() => ({
        select: vi.fn().mockReturnThis(),
        eq: vi.fn().mockReturnThis(),
        in: vi.fn().mockReturnThis(),
        order: vi.fn().mockReturnThis(),
        limit: vi.fn().mockReturnThis(),
        then: (resolve) => Promise.resolve({ data: [], error: null }).then(resolve),
      })),
    });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_unknown' }) });
    expect(res.status).toBe(404);
  });

  it('returns 403 on self-approval (initiator === approver)', async () => {
    authedAs('user_initiator');
    setupSignoffEnv({ initiator: 'user_initiator', actionHash: 'a' });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(403);
    const body = await res.json();
    expect(JSON.stringify(body)).toMatch(/initiator|self/i);
  });

  // Regression for commit 7c5cfcf: in production auth.entity is the full
  // entity ROW, not an id string. The old `auth.entity === initiatorId`
  // compared object-to-string — always false — so self-approval was never
  // blocked on the live path, even though the string-mocked test above
  // passed. This feeds the production object shape; it fails on the old code
  // and passes only because authEntityId() now derives the id.
  it('blocks self-approval when auth.entity is the entity ROW (production shape)', async () => {
    authedAs({ id: 'uuid-init', entity_id: 'user_initiator', api_key_hash: 'secret_hash', private_key_encrypted: 'secret_pk' });
    setupSignoffEnv({ initiator: 'user_initiator', actionHash: 'a' });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(403);
    const body = await res.json();
    // And the secret-bearing row must never echo into the response.
    expect(JSON.stringify(body)).not.toMatch(/secret_hash|secret_pk/);
  });

  it('returns 409 on action_hash mismatch (approval_action_hash != issued)', async () => {
    authedAs('user_approver');
    setupSignoffEnv({ initiator: 'user_initiator', actionHash: 'real_hash' });
    const res = await approveSignoff(req({ approved_action_hash: 'tampered_hash' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(409);
  });

  it('returns 403 when authenticated approver is not the signoff-bound approver', async () => {
    authedAs('wrong_approver');
    setupSignoffEnv({ initiator: 'user_initiator', approver: 'user_approver', actionHash: 'a' });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(403);
  });

  it('returns 403 when bearer-key approval attempts a Class-A-required receipt', async () => {
    authedAs('user_approver');
    setupSignoffEnv({ initiator: 'user_initiator', approver: 'user_approver', actionHash: 'a', requiredAssurance: 'A' });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(403);
    expect((await res.json()).type).toContain('insufficient_assurance');
  });

  it('returns 403 when bearer-key rejection attempts a Class-A-required receipt', async () => {
    authedAs('user_approver');
    setupSignoffEnv({ initiator: 'user_initiator', approver: 'user_approver', actionHash: 'a', requiredAssurance: 'A' });
    const res = await rejectSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(403);
    expect((await res.json()).type).toContain('insufficient_assurance');
  });

  it('returns 410 when signoff approval window expired', async () => {
    authedAs('user_approver');
    setupSignoffEnv({
      initiator: 'user_initiator',
      actionHash: 'a',
      expiresAt: new Date(Date.now() - 1e6).toISOString(),
    });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(410);
  });

  // Happy path — a distinct approver, matching hash, valid window, no prior
  // decision: reaches the insert and records the decision. This is the bulk
  // of the handler that no prior test exercised (lines past the guards).
  it('records an approval (200) and labels the decision key_class C', async () => {
    authedAs('user_approver');
    setupSignoffEnv({ initiator: 'user_initiator', actionHash: 'a' });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.decision).toBe('approved');
    expect(body.approver_id).toBe('user_approver');
  });

  it('returns 409 when the signoff was already decided', async () => {
    authedAs('user_approver');
    setupSignoffEnv({
      initiator: 'user_initiator',
      actionHash: 'a',
      priorDecisions: [{ event_type: 'guard.signoff.approved', after_state: { signoff_id: 'sig_1' } }],
    });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(409);
  });

  it('returns 409 when a concurrent decision wins the unique index (23505)', async () => {
    authedAs('user_approver');
    setupSignoffEnv({ initiator: 'user_initiator', actionHash: 'a', insertError: { code: '23505' } });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(409);
  });

  it('returns 500 on a non-race insert error', async () => {
    authedAs('user_approver');
    setupSignoffEnv({ initiator: 'user_initiator', actionHash: 'a', insertError: { code: '42000', message: 'boom' } });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(500);
  });

  it('returns 401 when the request is unauthenticated', async () => {
    mockAuthenticateRequest.mockResolvedValue({ error: 'Missing API key', status: 401 });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(401);
  });

  it('returns 500 when the data client throws (catch path)', async () => {
    authedAs('user_approver');
    mockGetGuardedClient.mockImplementation(() => { throw new Error('client init boom'); });
    const res = await approveSignoff(req({ approved_action_hash: 'a' }), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(500);
  });
});

// ─── POST /api/v1/signoffs/:id/reject ─────────────────────────────────────

describe('POST /api/v1/signoffs/:id/reject', () => {
  it('returns 400 when approved_action_hash missing (same shape as approve)', async () => {
    authedAs('user_2');
    const res = await rejectSignoff(req({}), { params: Promise.resolve({ signoffId: 'sig_1' }) });
    expect(res.status).toBe(400);
  });
});

// ─── POST /api/v1/trust-receipts/:id/execution (#6 enforcement adapter) ──────
describe('POST /api/v1/trust-receipts/:id/execution', () => {
  const EXECUTED = { action_type: 'payment.release', target: 'acct_9f12', amount: 50000 };
  const APPROVED_HASH = executedActionHash(EXECUTED); // 'match' when stored action_hash === this
  const HIGH_RISK_EXECUTED = {
    organization_id: 'org_1',
    actor_id: 'sys',
    action_type: 'large_payment_release',
    target_resource_id: 'payment_1',
    policy_id: 'policy_default_large_payment_release',
    policy_hash: 'sha256:policy',
    amount: 50000,
    currency: 'USD',
  };
  const HIGH_RISK_HASH = executedActionHash(HIGH_RISK_EXECUTED);
  const HIGH_RISK_BINDING = buildExecutionBindingContract({
    canonicalAction: HIGH_RISK_EXECUTED,
    decision: { signoffRequired: true, requiredAssurance: 'A' },
  });
  const RECEIPT_ID = 'tr_' + 'e'.repeat(32);
  const P = { params: Promise.resolve({ receiptId: RECEIPT_ID }) };

  function timeline(events) {
    mockGetGuardedClient.mockReturnValue(makeSupabase({ audit_events: { resolve: { data: events, error: null } } }));
  }

  function created(overrides = {}) {
    return {
      event_type: 'guard.trust_receipt.created',
      actor_id: overrides.actor_id || 'sys',
      after_state: { organization_id: 'org_1', action_hash: APPROVED_HASH, ...(overrides.after_state || {}) },
    };
  }

  it('returns 401 when unauthenticated', async () => {
    mockAuthenticateRequest.mockResolvedValue({ error: 'no auth' });
    expect((await attestExecution(req({}), P)).status).toBe(401);
  });

  it('returns 400 without executed_action', async () => {
    authedAs('sys');
    expect((await attestExecution(req({ executing_system: 's' }), P)).status).toBe(400);
  });

  it('blocks same-organization peer execution attestation without receipt.execute', async () => {
    authedAs('peer', { permissions: ['read', 'write'] });
    timeline([
      created({ actor_id: 'owner' }),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ]);

    const res = await attestExecution(
      req({ executed_action: EXECUTED, executing_system: 's' }),
      P,
    );

    expect(res.status).toBe(404);
    expect((await res.json()).type).toContain('receipt_not_found');
  });

  it('allows same-organization peer execution attestation with receipt.execute', async () => {
    authedAs('executor', { permissions: ['receipt.execute'] });
    timeline([
      created({ actor_id: 'owner' }),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ]);

    const res = await attestExecution(
      req({ executed_action: EXECUTED, executing_system: 's' }),
      P,
    );

    expect(res.status).toBe(201);
  });

  it('lets a least-privilege Cloud receipt.execute key attest a same-tenant execution', async () => {
    mockAuthenticateCloudRequest.mockResolvedValue({
      tenantId: 'org_1', environment: 'production', permissions: ['receipt.execute'], keyId: 'key-executor',
    });
    timeline([
      created({ actor_id: 'owner' }),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ]);

    const res = await attestExecution(
      req({ executed_action: EXECUTED, executing_system: 's' }, 'ept_live_executor'),
      P,
    );

    expect(res.status).toBe(201);
  });

  it('returns 409 when the receipt was never consumed (blocked-until-consume half)', async () => {
    authedAs('sys');
    timeline([created()]);
    const res = await attestExecution(req({ executed_action: EXECUTED, executing_system: 's' }), P);
    expect(res.status).toBe(409);
    expect((await res.json()).detail).toMatch(/consumed/i);
  });

  it('refuses to use a historical observe receipt as execution authority', async () => {
    authedAs('sys');
    timeline([
      created({ after_state: {
        enforcement_mode: 'observe',
        decision: 'observe',
        observed_decision: 'deny',
      } }),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ]);

    const res = await attestExecution(
      req({ executed_action: EXECUTED, executing_system: 's' }),
      P,
    );

    expect(res.status).toBe(409);
    expect((await res.json()).type).toContain('observe_receipt_not_authority');
  });

  it('attests a matching execution (binding_status: match)', async () => {
    authedAs('sys');
    timeline([
      created(),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ]);
    const res = await attestExecution(req({ executed_action: EXECUTED, executing_system: 's', execution_id: 'ex_1' }), P);
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.binding_status).toBe('match');
    expect(body.executed_action_hash).toBe(body.approved_action_hash);
  });

  it('attests a high-risk execution only when observed fields match the contract', async () => {
    authedAs('sys');
    timeline([
      created({ after_state: { action_hash: HIGH_RISK_HASH, execution_binding: HIGH_RISK_BINDING } }),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ]);
    const res = await attestExecution(req({
      executed_action: HIGH_RISK_EXECUTED,
      observed_action: HIGH_RISK_EXECUTED,
      executing_system: 'payments_core',
      execution_id: 'ex_2',
    }), P);

    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.binding_status).toBe('match');
    expect(body.execution_binding_check.ok).toBe(true);
    expect(body.execution_binding_check.required).toBe(true);
  });

  it('requires a system-observed action for high-risk execution binding', async () => {
    authedAs('sys');
    timeline([
      created({ after_state: { action_hash: HIGH_RISK_HASH, execution_binding: HIGH_RISK_BINDING } }),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ]);
    const res = await attestExecution(req({
      executed_action: HIGH_RISK_EXECUTED,
      executing_system: 'payments_core',
      execution_id: 'ex_missing_observed',
    }), P);

    expect(res.status).toBe(400);
    expect((await res.json()).type).toContain('missing_observed_action');
  });

  it('rejects high-risk execution when system-observed fields drift from the receipt', async () => {
    authedAs('sys');
    timeline([
      created({ after_state: { action_hash: HIGH_RISK_HASH, execution_binding: HIGH_RISK_BINDING } }),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ]);
    const res = await attestExecution(req({
      executed_action: HIGH_RISK_EXECUTED,
      observed_action: { ...HIGH_RISK_EXECUTED, amount: 75000 },
      executing_system: 'payments_core',
      execution_id: 'ex_drift',
    }), P);

    expect(res.status).toBe(409);
    const body = await res.json();
    expect(body.type).toContain('execution_binding_mismatch');
    expect(body.execution_binding_check.ok).toBe(false);
    expect(body.execution_binding_check.mismatched_fields).toContain('amount');
  });

  it('refuses and records EXECUTION DRIFT when the executed action differs from approved', async () => {
    // A hash mismatch is never a successful execution record. The refusal used
    // to be gated on `execution_binding.required === true`, so a receipt with
    // no binding contract -- the common case -- had its drift written as
    // `guard.trust_receipt.executed` with binding_status 'drift' and answered
    // 201. That contradicts the `execution_drift_refused` conformance check
    // this project publishes in public/.well-known/agent-action-control.json.
    authedAs('sys');
    const inserted: any[] = [];
    mockGetGuardedClient.mockReturnValue({
      rpc: vi.fn().mockResolvedValue({ data: null, error: null }),
      from: vi.fn(() => {
        const chain: any = {
          select: vi.fn().mockReturnThis(),
          eq: vi.fn().mockReturnThis(),
          order: vi.fn().mockReturnThis(),
          insert: vi.fn(async (row: any) => {
            inserted.push(row);
            return { data: null, error: null };
          }),
          then: (resolve: any) => Promise.resolve({
            data: [
              created({ after_state: { action_hash: 'sha256:not-the-executed-action' } }),
              { event_type: 'guard.trust_receipt.consumed', after_state: {} },
            ],
            error: null,
          }).then(resolve),
        };
        return chain;
      }),
    });

    const res = await attestExecution(req({ executed_action: EXECUTED, executing_system: 's' }), P);

    expect(res.status).toBe(409);
    const body = await res.json();
    expect(body.type).toContain('execution_action_drift');
    expect(body.binding_status).toBe('drift');
    expect(inserted).toHaveLength(1);
    expect(inserted[0].event_type).toBe('guard.trust_receipt.execution_drift');
    expect(inserted[0].after_state.binding_status).toBe('drift');
  });

  it('refuses a drifting execution even when no execution binding is required', async () => {
    authedAs('sys');
    timeline([
      created({ after_state: { action_hash: 'sha256:not-the-executed-action', execution_binding: null } }),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ]);
    const res = await attestExecution(req({ executed_action: EXECUTED, executing_system: 's' }), P);
    expect(res.status).toBe(409);
    expect((await res.json()).binding_status).toBe('drift');
  });

  it('returns 409 when an execution attestation already exists', async () => {
    authedAs('sys');
    timeline([
      created(),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
      { event_type: 'guard.trust_receipt.executed', after_state: {} },
    ]);
    expect((await attestExecution(req({ executed_action: EXECUTED, executing_system: 's' }), P)).status).toBe(409);
  });

  /**
   * A consumed payment receipt. `inserted` lists what requests add to the audit log. No
   * request sees what another one added, as when two arrive at once.
   */
  function consumedPayment(binding: unknown = HIGH_RISK_BINDING) {
    const inserted: any[] = [];
    const events = [
      created({ after_state: { action_hash: HIGH_RISK_HASH, execution_binding: binding } }),
      { event_type: 'guard.trust_receipt.consumed', after_state: { consumed_by_system: 'payments_core' } },
    ];
    const query: any = {
      select: () => query, eq: () => query, order: () => query,
      insert: async (row: any) => {
        if (inserted.some(({ id }) => id === row.id)) return { error: { code: '23505' } };
        inserted.push(row);
        return { error: null };
      },
      then: (resolve: any) => resolve({ data: events, error: null }),
    };
    mockGetGuardedClient.mockReturnValue({ from: () => query });
    authedAs('sys');
    return inserted;
  }

  describe('a report that states values instead of the canonical action', () => {
    const report = (observed_action: unknown) => attestExecution(req({ observed_action }), P);

    it('records which values are as approved and which are not stated', async () => {
      const inserted = consumedPayment();
      const { target_resource_id, amount } = HIGH_RISK_EXECUTED;
      const res = await report({ target_resource_id, amount });
      expect(res.status).toBe(201);
      const body = await res.json();
      expect(body).toMatchObject({ status: 'executed', binding_status: 'partly_stated', as_approved: ['target_resource_id', 'amount'] });
      expect(body.not_stated).toContain('currency');
      // No canonical action was reported, so no hash of one may be claimed.
      expect(body).not.toHaveProperty('executed_action_hash');
      expect(inserted).toMatchObject([{
        event_type: 'guard.trust_receipt.executed',
        after_state: { executed_action_hash: null, binding_status: 'partly_stated', executing_system: 'payments_core', stated_values: { target_resource_id, amount } },
      }]);
    });

    it.each([
      ['a value that differs', { amount: 75000 }, ['amount']],
      ['a value the approval does not name', { amount: HIGH_RISK_EXECUTED.amount, iban: 'DE02120300000000202051' }, ['iban']],
    ])('records %s as drift', async (_case, stated, different) => {
      const inserted = consumedPayment();
      const res = await report(stated);
      expect(res.status).toBe(409);
      expect(await res.json()).toMatchObject({ type: expect.stringContaining('execution_binding_mismatch'), binding_status: 'drift', different });
      expect(inserted).toMatchObject([{ event_type: 'guard.trust_receipt.execution_drift', after_state: { different, stated_values: stated } }]);
    });

    // A receipt takes one report. A slip in its form must not use that one up.
    it.each([
      ['no value', {}, undefined, /states no value/],
      ['only empty values', { amount: null }, undefined, /states no value/],
      ['an unknown member', { amount: 1, amonut: 2 }, undefined, /does not know: amonut/],
      ['a member of Object.prototype', JSON.parse('{"__proto__": 1}'), undefined, /does not know: __proto__/],
      ['another type', { amount: '82000' }, undefined, /amount must be a number, as in the approved action/],
      ['a currency in another form', { currency: 'usd' }, undefined, /currency must be a three-letter uppercase code/],
      ['an empty text', { target_resource_id: '' }, undefined, /target_resource_id is empty\. Leave out what is not known\./],
      ['a receipt that keeps no approved values', { amount: 1 }, null, /keeps no approved values/],
    ])('refuses %s before anything is recorded', async (_case, stated, binding, detail) => {
      const inserted = consumedPayment(binding);
      const res = await report(stated);
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ type: expect.stringContaining('invalid_observed_action'), detail: expect.stringMatching(detail) });
      expect(inserted).toEqual([]);
    });

    it.each([
      ['two differences', { observed_action: { amount: 1 } }, { observed_action: { amount: 2 } }],
      ['a difference and a match', { observed_action: { amount: 1 } }, { observed_action: { amount: HIGH_RISK_EXECUTED.amount } }],
      ['a report with the canonical action and one without', { observed_action: { amount: 1 } },
        { executed_action: HIGH_RISK_EXECUTED, observed_action: HIGH_RISK_EXECUTED, executing_system: 'payments_core' }],
    ])('keeps the first of %s that arrive at once', async (_case, first, second) => {
      const inserted = consumedPayment();
      expect((await attestExecution(req(first), P)).status).toBe(409);
      const res = await attestExecution(req(second), P);
      expect(res.status).toBe(409);
      expect((await res.json()).type).toContain('execution_already_attested');
      expect(inserted).toMatchObject([{ after_state: { stated_values: first.observed_action } }]);
      expect(inserted[0].id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$/);
    });

    it('says in a report with the canonical action, too, what the executor did not observe', async () => {
      const inserted = consumedPayment();
      const res = await attestExecution(req({
        executed_action: HIGH_RISK_EXECUTED, observed_action: { amount: HIGH_RISK_EXECUTED.amount }, executing_system: 'payments_core',
      }), P);
      expect(res.status).toBe(201);
      const body = await res.json();
      expect(body).toMatchObject({ binding_status: 'match', as_approved: ['amount'] });
      expect(body.not_stated).toContain('currency');
      expect(inserted[0].after_state.not_stated).toEqual(body.not_stated);
    });
  });

  describe('a report that nothing ran, or that nobody knows', () => {
    it.each([
      ['not_executed', { reason: 'stopped_before_start' }],
      ['not_executed', { reason: 'refused_by_provider', execution_id: 'err_402' }],
      ['indeterminate', { reason: 'TimeoutError' }],
      ['indeterminate', {}],
    ])('records %s %j as the one report', async (outcome, rest) => {
      const inserted = consumedPayment();
      const res = await attestExecution(req({ outcome, ...rest }), P);
      expect(res.status).toBe(201);
      const body = await res.json();
      expect(body).toEqual({ receipt_id: expect.any(String), status: outcome, reason: rest.reason ?? null, approved_action_hash: HIGH_RISK_HASH });
      expect(inserted).toMatchObject([{
        event_type: `guard.trust_receipt.${outcome}`,
        after_state: { receipt_status: outcome, reason: rest.reason ?? null, execution_id: rest.execution_id ?? null, executing_system: 'payments_core' },
      }]);
      // Whatever comes next, also a report of what ran, is a second report.
      const next = await attestExecution(req({ observed_action: { amount: HIGH_RISK_EXECUTED.amount } }), P);
      expect((await next.json()).type).toContain('execution_already_attested');
      expect(inserted).toHaveLength(1);
    });

    it.each([
      ['an outcome it does not know', { outcome: 'failed' }, /not_executed or indeterminate/],
      ['a success', { outcome: 'executed' }, /leave it out and send what ran/],
      ['values of something that did not run', { outcome: 'not_executed', reason: 'stopped_before_start', observed_action: { amount: 1 } }, /has no executed_action or observed_action/],
      ['"nothing ran" without saying how that is known', { outcome: 'not_executed' }, /how it is known that nothing ran/],
      ['a timeout as "nothing ran"', { outcome: 'not_executed', reason: 'TimeoutError' }, /If it is not known, the outcome is indeterminate/],
      ['a refusal without what the provider called it', { outcome: 'not_executed', reason: 'refused_by_provider' }, /execution_id must hold/],
      ['the message of an error', { outcome: 'indeterminate', reason: 'connect ECONNREFUSED 10.0.0.4:443' }, /the kind of error/],
    ])('refuses %s before anything is recorded', async (_case, body, detail) => {
      const inserted = consumedPayment();
      const res = await attestExecution(req(body), P);
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ type: expect.stringContaining('invalid_outcome'), detail: expect.stringMatching(detail) });
      expect(inserted).toEqual([]);
    });
  });

  it('refuses execution attestation from a different organization even when the receipt id is known', async () => {
    authedAs({ entity_id: 'evil_sys', organization_id: 'org_2' });
    timeline([
      created({ actor_id: 'victim_sys' }),
      { event_type: 'guard.trust_receipt.consumed', after_state: {} },
    ]);
    const res = await attestExecution(req({ executed_action: EXECUTED, executing_system: 'evil' }), P);
    expect(res.status).toBe(404);
  });
});
