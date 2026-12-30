/**
 * EP Handshake — Route-to-Service Integration Tests (Audit Issue #7)
 *
 * Tests that route handler functions pass the correct arguments to service
 * functions. Imports route handlers directly and calls them with mock Request
 * objects. Mocks @/lib/supabase (authenticateRequest) and @/lib/handshake
 * so we can verify EXACTLY what the routes pass to the service layer.
 *
 * @license Apache-2.0
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';

// ============================================================================
// Helpers
// ============================================================================

function createMockRequest(method, url, body = null) {
  return new Request(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
}

/** Parse JSON from a NextResponse */
async function responseJson(response) {
  return response.json();
}

// ============================================================================
// Mock: @/lib/supabase — authenticateRequest always succeeds
// ============================================================================

const mockAuthenticateRequest = vi.fn().mockResolvedValue({
  entity: { entity_id: 'test-entity-123', id: 'test-entity-123' },
});

// Mock getServiceClient to return a chainable query builder for access control checks
function createMockSupabase(partyResult = { data: { id: 'party-1' } }) {
  const chain = {
    select: vi.fn().mockReturnThis(),
    eq: vi.fn().mockReturnThis(),
    order: vi.fn().mockReturnThis(),
    limit: vi.fn().mockReturnThis(),
    maybeSingle: vi.fn().mockResolvedValue(partyResult),
  };
  return { from: vi.fn().mockReturnValue(chain), _chain: chain };
}

const mockSupabase = createMockSupabase();
const mockGetServiceClient = vi.fn().mockReturnValue(mockSupabase);

vi.mock('@/lib/supabase', () => ({
  authenticateRequest: (...args) => mockAuthenticateRequest(...args),
  authEntityId: (auth) => typeof auth?.entity === 'string'
    ? auth.entity
    : auth?.entity?.entity_id || auth?.entity?.id || '',
  getServiceClient: (...args) => mockGetServiceClient(...args),
}));

// ============================================================================
// Mock: @/lib/handshake — all service functions are vi.fn() stubs
// ============================================================================

const mockInitiateHandshake = vi.fn().mockResolvedValue({
  handshake_id: 'eph_test_123',
  mode: 'mutual',
  status: 'initiated',
});

const mockListHandshakes = vi.fn().mockResolvedValue({
  handshakes: [{ handshake_id: 'eph_test_123' }],
});

const mockGetHandshake = vi.fn().mockResolvedValue({
  handshake_id: 'eph_test_123',
  mode: 'mutual',
  status: 'initiated',
  parties: [],
  presentations: [],
});

const mockAddPresentation = vi.fn().mockResolvedValue({
  presentation_id: 'pres_test_456',
  party_role: 'initiator',
});

const mockVerifyHandshake = vi.fn().mockResolvedValue({
  handshake_id: 'eph_test_123',
  outcome: 'accepted',
  reason_codes: [],
});

const mockRevokeHandshake = vi.fn().mockResolvedValue({
  handshake_id: 'eph_test_123',
  status: 'revoked',
});

vi.mock('@/lib/handshake', () => ({
  initiateHandshake: (...args) => mockInitiateHandshake(...args),
  listHandshakes: (...args) => mockListHandshakes(...args),
  getHandshake: (...args) => mockGetHandshake(...args),
  addPresentation: (...args) => mockAddPresentation(...args),
  verifyHandshake: (...args) => mockVerifyHandshake(...args),
  revokeHandshake: (...args) => mockRevokeHandshake(...args),
}));

// ============================================================================
// Mock: @/lib/handshake-auth — authorization passes by default
// ============================================================================

const mockAuthorizeHandshakeVerify = vi.fn().mockResolvedValue(undefined);
const mockAuthorizeHandshakePresent = vi.fn().mockResolvedValue(undefined);

vi.mock('@/lib/handshake-auth', () => ({
  authorizeHandshakeVerify: (...args) => mockAuthorizeHandshakeVerify(...args),
  authorizeHandshakePresent: (...args) => mockAuthorizeHandshakePresent(...args),
  resolveAuthEntityId: (actor) => {
    if (!actor) return null;
    if (typeof actor === 'string') return actor;
    return actor.entity_id || actor.id || actor.entity_ref || null;
  },
}));

// ============================================================================
// Mock: @/lib/errors — use real implementations
// ============================================================================

// Let @/lib/errors resolve normally (it uses NextResponse which is available
// in the vitest environment via next/server).

// ============================================================================
// Import route handlers (after mocks are set up)
// ============================================================================

import { POST as createPost, GET as listGet } from '@/app/api/handshake/route';
import { POST as presentPost } from '@/app/api/handshake/[handshakeId]/present/route';
import { POST as verifyPost } from '@/app/api/handshake/[handshakeId]/verify/route';
import { POST as revokePost } from '@/app/api/handshake/[handshakeId]/revoke/route';
import { GET as detailGet } from '@/app/api/handshake/[handshakeId]/route';
import { GET as policiesGet } from '@/app/api/handshake-policies/route';
import { HandshakeError } from '@/lib/handshake/errors';

// ============================================================================
// Reset mocks before each test
// ============================================================================

beforeEach(() => {
  vi.clearAllMocks();
  mockAuthenticateRequest.mockResolvedValue({ entity: { entity_id: 'test-entity-123', id: 'test-entity-123' } });
  // Reset getServiceClient to return a mock with party found (access control passes)
  const freshMock = createMockSupabase();
  mockGetServiceClient.mockReturnValue(freshMock);
  mockAuthorizeHandshakePresent.mockResolvedValue(undefined);
  mockAuthorizeHandshakeVerify.mockResolvedValue(undefined);
  mockInitiateHandshake.mockResolvedValue({
    handshake_id: 'eph_test_123',
    mode: 'mutual',
    status: 'initiated',
  });
  mockListHandshakes.mockResolvedValue({
    handshakes: [{ handshake_id: 'eph_test_123' }],
  });
  mockGetHandshake.mockResolvedValue({
    handshake_id: 'eph_test_123',
    mode: 'mutual',
    status: 'initiated',
    parties: [],
    presentations: [],
  });
  mockAddPresentation.mockResolvedValue({
    presentation_id: 'pres_test_456',
    party_role: 'initiator',
  });
  mockVerifyHandshake.mockResolvedValue({
    handshake_id: 'eph_test_123',
    outcome: 'accepted',
    reason_codes: [],
  });
  mockRevokeHandshake.mockResolvedValue({
    handshake_id: 'eph_test_123',
    status: 'revoked',
  });
});

// ============================================================================
// Tests
// ============================================================================

describe('POST /api/handshake (create)', () => {
  // initiator.entity_ref must match auth entity ('test-entity-123') per Finding 3
  const validBody = {
    mode: 'mutual',
    policy_id: 'pol_abc',
    parties: [
      { role: 'initiator', entity_ref: 'test-entity-123' },
      { role: 'responder', entity_ref: 'ent_2' },
    ],
  };

  it('1. passes actor inside single object to initiateHandshake (not as second arg)', async () => {
    const req = createMockRequest('POST', 'http://localhost/api/handshake', validBody);
    await createPost(req);

    expect(mockInitiateHandshake).toHaveBeenCalledTimes(1);
    // Should be called with a single object argument containing actor
    const callArgs = mockInitiateHandshake.mock.calls[0];
    expect(callArgs).toHaveLength(1);
    expect(callArgs[0]).toHaveProperty('actor');
    expect(callArgs[0].actor).toBe('test-entity-123');
    expect(callArgs[0]).toHaveProperty('mode', 'mutual');
    expect(callArgs[0]).toHaveProperty('policy_id', 'pol_abc');
    expect(callArgs[0]).toHaveProperty('parties', validBody.parties);
  });

  it('2. passes payload, binding_ttl_ms, idempotency_key when provided', async () => {
    const body = {
      ...validBody,
      payload: { tx: '0xabc' },
      binding_ttl_ms: 300000,
      idempotency_key: 'idem_123',
    };
    const req = createMockRequest('POST', 'http://localhost/api/handshake', body);
    await createPost(req);

    const arg = mockInitiateHandshake.mock.calls[0][0];
    expect(arg.payload).toEqual({ tx: '0xabc' });
    expect(arg.binding_ttl_ms).toBe(300000);
    expect(arg.idempotency_key).toBe('idem_123');
  });

  it('3. passes interaction_id correctly', async () => {
    const body = {
      ...validBody,
      interaction_id: 'int_xyz',
    };
    const req = createMockRequest('POST', 'http://localhost/api/handshake', body);
    await createPost(req);

    const arg = mockInitiateHandshake.mock.calls[0][0];
    expect(arg.interaction_id).toBe('int_xyz');
  });

  it('4. returns 400 when mode is missing', async () => {
    const body = { ...validBody };
    delete body.mode;
    const req = createMockRequest('POST', 'http://localhost/api/handshake', body);
    const res = await createPost(req);

    expect(res.status).toBe(400);
    const json = await responseJson(res);
    const detail = json.detail ?? json.error?.detail;
    expect(detail).toContain('mode');
    expect(mockInitiateHandshake).not.toHaveBeenCalled();
  });

  it('5. returns 400 when policy_id is missing', async () => {
    const body = { ...validBody };
    delete body.policy_id;
    const req = createMockRequest('POST', 'http://localhost/api/handshake', body);
    const res = await createPost(req);

    expect(res.status).toBe(400);
    const json = await responseJson(res);
    const detail = json.detail ?? json.error?.detail;
    expect(detail).toContain('policy_id');
    expect(mockInitiateHandshake).not.toHaveBeenCalled();
  });

  it('6. returns 400 when parties has fewer than 2 entries', async () => {
    const body = {
      ...validBody,
      parties: [{ role: 'initiator', entity_ref: 'ent_1' }],
    };
    const req = createMockRequest('POST', 'http://localhost/api/handshake', body);
    const res = await createPost(req);

    expect(res.status).toBe(400);
    const json = await responseJson(res);
    const detail = json.detail ?? json.error?.detail;
    expect(detail).toContain('parties');
    expect(mockInitiateHandshake).not.toHaveBeenCalled();
  });

  it('7. returns 201 on success', async () => {
    const req = createMockRequest('POST', 'http://localhost/api/handshake', validBody);
    const res = await createPost(req);

    expect(res.status).toBe(201);
    const json = await responseJson(res);
    expect(json.handshake_id).toBe('eph_test_123');
  });

  it('8. says where the policy IDs are when policy_id is not one', async () => {
    mockInitiateHandshake.mockRejectedValueOnce(Object.assign(new Error('Policy not found'), {
      name: 'HandshakeError', status: 400, code: 'POLICY_NOT_FOUND',
    }));
    const req = createMockRequest('POST', 'http://localhost/api/handshake', { ...validBody, policy_id: 'standard' });
    const res = await createPost(req);

    expect(res.status).toBe(404);
    expect((await responseJson(res)).error).toMatchObject({
      code: 'EP-5001', detail: expect.stringContaining('GET /api/handshake-policies'),
    });
  });
});

describe('POST /api/handshake/:id/present', () => {
  const handshakeId = 'eph_test_123';
  const mockParams = { params: Promise.resolve({ handshakeId }) };

  const validBody = {
    party_role: 'initiator',
    presentation_type: 'verifiable_credential',
    claims: { name: 'Alice', age: 30 },
    issuer_ref: 'iss_abc',
    disclosure_mode: 'selective',
  };

  it('8. passes party_role as second positional argument (not inside object)', async () => {
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/present`, validBody);
    await presentPost(req, mockParams);

    expect(mockAddPresentation).toHaveBeenCalledTimes(1);
    const callArgs = mockAddPresentation.mock.calls[0];
    // addPresentation(handshakeId, partyRole, presentation, actor)
    expect(callArgs[0]).toBe(handshakeId);
    expect(callArgs[1]).toBe('initiator');
  });

  it('9. passes presentation as {type, data, issuer_ref, disclosure_mode} object', async () => {
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/present`, validBody);
    await presentPost(req, mockParams);

    const callArgs = mockAddPresentation.mock.calls[0];
    const presentationArg = callArgs[2];
    expect(presentationArg).toEqual({
      type: 'verifiable_credential',
      data: { name: 'Alice', age: 30 },
      issuer_ref: 'iss_abc',
      disclosure_mode: 'selective',
      issuer_proof: undefined,
    });
  });

  it('passes a well-formed issuer proof through without trusting client verification claims', async () => {
    const proof = {
      profile: 'EP-HANDSHAKE-ISSUER-PROOF-v1',
      algorithm: 'Ed25519',
      key_id: 'iss_abc',
      signature: 'A'.repeat(86),
    };
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/present`, {
      ...validBody,
      issuer_proof: proof,
    });
    const res = await presentPost(req, mockParams);
    expect(res.status).toBe(201);
    expect(mockAddPresentation.mock.calls[0][2]).toEqual(expect.objectContaining({ issuer_proof: proof }));
  });

  it('rejects issuer proof key substitution and unknown proof members before writing', async () => {
    const proof = {
      profile: 'EP-HANDSHAKE-ISSUER-PROOF-v1',
      algorithm: 'Ed25519',
      key_id: 'attacker-key',
      signature: 'A'.repeat(86),
      verified: true,
    };
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/present`, {
      ...validBody,
      issuer_proof: proof,
    });
    const res = await presentPost(req, mockParams);
    expect(res.status).toBe(400);
    expect(mockAddPresentation).not.toHaveBeenCalled();
  });

  it('10. passes actor as fourth argument', async () => {
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/present`, validBody);
    await presentPost(req, mockParams);

    const callArgs = mockAddPresentation.mock.calls[0];
    expect(callArgs[3]).toBe('test-entity-123');
  });

  it('11. returns 400 when party_role is missing', async () => {
    const body = { ...validBody };
    delete body.party_role;
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/present`, body);
    const res = await presentPost(req, mockParams);

    expect(res.status).toBe(400);
    const json = await responseJson(res);
    const detail = json.detail ?? json.error?.detail;
    expect(detail).toContain('party_role');
    expect(mockAddPresentation).not.toHaveBeenCalled();
  });

  it('12. returns 400 when presentation_type is missing', async () => {
    const body = { ...validBody };
    delete body.presentation_type;
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/present`, body);
    const res = await presentPost(req, mockParams);

    expect(res.status).toBe(400);
    const json = await responseJson(res);
    const detail = json.detail ?? json.error?.detail;
    expect(detail).toContain('presentation_type');
    expect(mockAddPresentation).not.toHaveBeenCalled();
  });

  // ── IDOR regression (CRITICAL audit finding) ──────────────────────────────
  // The route authenticated but never authorized party ownership, so any
  // authenticated entity could post a presentation to any handshake as any
  // role. These lock the guard in place.
  it('13. IDOR: rejects with 403 and does NOT write when caller is not the party owner', async () => {
    const denial = Object.assign(
      new Error("Caller does not own the 'initiator' party role on this handshake"),
      { name: 'HandshakeError', status: 403 },
    );
    mockAuthorizeHandshakePresent.mockRejectedValueOnce(denial);

    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/present`, validBody);
    const res = await presentPost(req, mockParams);

    expect(res.status).toBe(403);
    expect(mockAddPresentation).not.toHaveBeenCalled();
  });

  it('14. wires authorizeHandshakePresent with (supabase, authEntityId, handshakeId, party_role) before writing', async () => {
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/present`, validBody);
    await presentPost(req, mockParams);

    expect(mockAuthorizeHandshakePresent).toHaveBeenCalledTimes(1);
    const args = mockAuthorizeHandshakePresent.mock.calls[0];
    // (supabase, authEntityId, handshakeId, partyRole)
    expect(args[1]).toBe('test-entity-123'); // resolveAuthEntityId(auth.entity)
    expect(args[2]).toBe(handshakeId);
    expect(args[3]).toBe('initiator');
    expect(mockAddPresentation).toHaveBeenCalledTimes(1);
  });
});

describe('POST /api/handshake/:id/verify', () => {
  const handshakeId = 'eph_test_123';
  const mockParams = { params: Promise.resolve({ handshakeId }) };

  it('13. passes options object {actor, payload} as second argument', async () => {
    const rawPayload = { action: 'connect', target: 'service-xyz' };
    const body = { payload: rawPayload };
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/verify`, body);
    await verifyPost(req, mockParams);

    expect(mockVerifyHandshake).toHaveBeenCalledTimes(1);
    const callArgs = mockVerifyHandshake.mock.calls[0];
    expect(callArgs[0]).toBe(handshakeId);
    expect(callArgs[1]).toEqual({
      actor: 'test-entity-123',
      payload: rawPayload,
      nonce: null,
      action_hash: null,
      policy_hash: null,
    });
  });

  it('14. handles missing body gracefully (defaults to empty object)', async () => {
    // Send a request with no body — the route uses .json().catch(() => ({}))
    const req = new Request(`http://localhost/api/handshake/${handshakeId}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
    });
    await verifyPost(req, mockParams);

    expect(mockVerifyHandshake).toHaveBeenCalledTimes(1);
    const callArgs = mockVerifyHandshake.mock.calls[0];
    expect(callArgs[0]).toBe(handshakeId);
    expect(callArgs[1]).toEqual({
      actor: 'test-entity-123',
      payload: null,
      nonce: null,
      action_hash: null,
      policy_hash: null,
    });
  });

  it('15. returns success with verification result', async () => {
    const body = {};
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/verify`, body);
    const res = await verifyPost(req, mockParams);

    expect(res.status).toBe(200);
    const json = await responseJson(res);
    expect(json.outcome).toBe('accepted');
    expect(json.handshake_id).toBe('eph_test_123');
  });
});

describe('GET /api/handshake (list)', () => {
  it('16. calls listHandshakes (not getHandshake) with filters and actor', async () => {
    const req = createMockRequest('GET', 'http://localhost/api/handshake?status=initiated&mode=mutual&entity_ref=ent_1');
    await listGet(req);

    expect(mockListHandshakes).toHaveBeenCalledTimes(1);
    expect(mockGetHandshake).not.toHaveBeenCalled();

    const callArgs = mockListHandshakes.mock.calls[0];
    // listHandshakes(filters, actor)
    expect(callArgs[1]).toBe('test-entity-123');
  });

  it('17. passes filter params from query string correctly (entity_ref forced to auth entity)', async () => {
    // Finding 11: entity_ref is always forced to auth.entity, ignoring query param.
    // Updated: the route now passes the resolved entity_ref STRING (auth.entity.id
    // / .entity_id), not the full auth.entity object. listHandshakes operates on
    // entity_ref strings, not on the auth-context object — passing the object
    // was an earlier bug that surfaced as type confusion downstream.
    const req = createMockRequest('GET', 'http://localhost/api/handshake?status=verified&mode=delegated&entity_ref=ent_xyz');
    await listGet(req);

    const filters = mockListHandshakes.mock.calls[0][0];
    expect(filters).toEqual({
      entity_ref: 'test-entity-123',
      status: 'verified',
      mode: 'delegated',
    });
  });
});

describe('GET /api/handshake/:id (detail)', () => {
  it('18. calls getHandshake with handshakeId as first argument', async () => {
    const handshakeId = 'eph_detail_789';
    const mockParams = { params: Promise.resolve({ handshakeId }) };
    const req = createMockRequest('GET', `http://localhost/api/handshake/${handshakeId}`);
    await detailGet(req, mockParams);

    expect(mockGetHandshake).toHaveBeenCalledTimes(1);
    const callArgs = mockGetHandshake.mock.calls[0];
    expect(callArgs[0]).toBe('eph_detail_789');
  });
});

describe('POST /api/handshake/:id/revoke', () => {
  it('19. passes handshakeId, reason, and actor correctly', async () => {
    const handshakeId = 'eph_revoke_321';
    const mockParams = { params: Promise.resolve({ handshakeId }) };
    const body = { reason: 'policy_violation' };
    const req = createMockRequest('POST', `http://localhost/api/handshake/${handshakeId}/revoke`, body);
    await revokePost(req, mockParams);

    expect(mockRevokeHandshake).toHaveBeenCalledTimes(1);
    const callArgs = mockRevokeHandshake.mock.calls[0];
    expect(callArgs[0]).toBe('eph_revoke_321');
    expect(callArgs[1]).toBe('policy_violation');
    expect(callArgs[2]).toBe('test-entity-123');
  });
});

describe('What went wrong: the caller is told about a mistake, and never about the database', () => {
  const handshakeId = '11111111-1111-4111-8111-111111111111';
  const mockParams = { params: Promise.resolve({ handshakeId }) };
  const at = (path, body) => createMockRequest(body ? 'POST' : 'GET', `http://localhost/api/handshake/${path}`, body);
  const create = () => createPost(at('', {
    mode: 'mutual',
    policy_id: '22222222-2222-4222-8222-222222222222',
    parties: [{ role: 'initiator', entity_ref: 'test-entity-123' }, { role: 'verifier', entity_ref: 'ent_2' }],
  }));
  const present = () => presentPost(at(`${handshakeId}/present`, {
    party_role: 'initiator', presentation_type: 'self_asserted', claims: { name: 'A' },
  }), mockParams);
  const verify = () => verifyPost(at(`${handshakeId}/verify`, {}), mockParams);
  const revoke = () => revokePost(at(`${handshakeId}/revoke`, { reason: 'late' }), mockParams);
  const detail = () => detailGet(at(handshakeId), mockParams);
  const partyLookupFails = (error) => mockGetServiceClient.mockReturnValue(createMockSupabase({ data: null, error }));
  const notAUuid = { code: '22P02', message: 'invalid input syntax for type uuid: "x"' };

  it.each([
    ['present', present, mockAddPresentation, "Cannot add presentation to handshake in 'rejected' state"],
    ['verify', verify, mockVerifyHandshake, "Cannot verify handshake in 'rejected' state"],
  ])('%s: 409 for a handshake that has its verdict', async (_, call, library, message) => {
    library.mockRejectedValueOnce(new HandshakeError(message, 409, 'INVALID_STATE'));
    const res = await call();
    expect(res.status).toBe(409);
    expect((await res.json()).error).toMatchObject({ code: 'EP-3003', detail: message });
  });

  it('revoke: 409 for a handshake that has its verdict', async () => {
    mockRevokeHandshake.mockRejectedValueOnce(new HandshakeError('Handshake is no longer revocable', 409, 'INVALID_STATE'));
    const res = await revoke();
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({
      type: 'https://emiliaprotocol.ai/errors/invalid_state', status: 409, detail: 'Handshake is no longer revocable',
    });
  });

  it.each([
    ['present', present, mockAuthorizeHandshakePresent],
    ['verify', verify, mockAuthorizeHandshakeVerify],
  ])('%s: 400 for an ID that is not a UUID', async (_, call, guard) => {
    guard.mockRejectedValueOnce(new HandshakeError('The handshake ID must be a UUID', 400, 'INVALID_HANDSHAKE_ID'));
    const res = await call();
    expect(res.status).toBe(400);
    expect((await res.json()).error).toMatchObject({ code: 'EP-2001', detail: 'The handshake ID must be a UUID' });
  });

  it('detail and revoke: 400 for an ID that is not a UUID', async () => {
    partyLookupFails(notAUuid);
    const read = await detail();
    expect(read.status).toBe(400);
    expect((await read.json()).error).toMatchObject({ code: 'EP-2001', detail: 'The handshake ID must be a UUID' });
    const revoked = await revoke();
    expect(revoked.status).toBe(400);
    expect((await revoked.json()).detail).toBe('The handshake ID must be a UUID');
    expect(mockGetHandshake).not.toHaveBeenCalled();
    expect(mockRevokeHandshake).not.toHaveBeenCalled();
  });

  it('create: 400 when the parties do not fit the mode', async () => {
    const message = 'Mutual mode requires at least one responder party';
    mockInitiateHandshake.mockRejectedValueOnce(new HandshakeError(message, 400, 'MUTUAL_REQUIRES_RESPONDER'));
    const res = await create();
    expect(res.status).toBe(400);
    expect((await res.json()).error).toMatchObject({ code: 'EP-2001', detail: message });
  });

  it('verify: a body of null counts as an empty one', async () => {
    const res = await verifyPost(new Request(`http://localhost/api/handshake/${handshakeId}/verify`, {
      method: 'POST', body: 'null',
    }), mockParams);
    expect(res.status).toBe(200);
    expect(mockVerifyHandshake.mock.calls[0][1]).toMatchObject({ nonce: null, payload: null });
  });

  it.each([
    ['create', create, mockInitiateHandshake],
    ['present', present, mockAddPresentation],
    ['verify', verify, mockVerifyHandshake],
    ['revoke', revoke, mockRevokeHandshake],
  ])('%s: 500 without the message when the database fails', async (_, call, library) => {
    library.mockRejectedValueOnce(new HandshakeError('Failed to write: relation "secret_table" does not exist', 500, 'DB_ERROR'));
    const res = await call();
    expect(res.status).toBe(500);
    expect(await res.text()).not.toContain('secret_table');
  });

  it('handshake-policies: 500 without the message when the database fails', async () => {
    const client = createMockSupabase();
    client._chain.order = vi.fn()
      .mockReturnValueOnce(client._chain)
      .mockResolvedValueOnce({ data: null, error: { message: 'relation "secret_table" does not exist' } });
    mockGetServiceClient.mockReturnValue(client);
    const res = await policiesGet(createMockRequest('GET', 'http://localhost/api/handshake-policies'));
    expect(res.status).toBe(500);
    expect(await res.text()).not.toContain('secret_table');
  });
});
