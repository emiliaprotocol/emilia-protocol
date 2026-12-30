// SPDX-License-Identifier: Apache-2.0
//
// EP's WebAuthn call sites against the REAL @simplewebauthn/server verifier.
//
// Every other WebAuthn test in this repo mocks the library, so a major bump of
// it (v13 -> v14) could change what EP accepts without a single test noticing.
// This file drives a software authenticator (real P-256 signatures, real CBOR)
// through the enrollment, signoff-approval, mobile-pairing, mobile-passkey,
// Release Lock and Agent Adoption call sites with the library unmocked, and
// pins each property EP relies on with one positive case and one negative case
// per check:
//
//   origin, RP ID, challenge, user verification, signature counter (replay and
//   rollback), signature integrity, the ES256-only algorithm policy, and the
//   cross-origin (iframe) rule v14 added.
//
// It also pins what the library alone does not refuse: a cross-origin
// response whose browser omitted topOrigin (and every cross-origin
// registration), a P-384 key labelled ES256, and malformed attestation
// formats.
//
// Only the database, auth, and signoff-loading seams are mocked.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  generateRegistrationOptions,
  SettingsService,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import {
  buildCeremonyBinding,
  signoffCeremonyPolicy,
  signoffConfirmationPhrase,
} from '../lib/signoff/ceremony-policy.js';
import {
  createSoftAuthenticator,
  ed25519CoseKey,
  FLAG_UP,
  FLAG_UV,
  mlDsa44CoseKey,
  p384KeyLabelledEs256,
} from './helpers/soft-webauthn-authenticator.js';
import {
  isWebAuthnAuthenticatorTransport,
  WEBAUTHN_AUTHENTICATOR_TRANSPORTS,
} from '../lib/webauthn-transports.js';
import { isCanonicalizable } from '../lib/canonical-json.js';
import type { AgentAdoptionCredentialMaterial } from '../lib/agent-adoption/webauthn.js';

const RP = Object.freeze({ rpName: 'EMILIA Protocol', rpID: 'example.com', origin: 'https://example.com' });
const EVIL_ORIGIN = 'https://evil.example';
const EVIL_RP_ID = 'evil.example';

const CHALLENGE_BYTES = Buffer.from('signed-context-challenge-v14-migration');
const CHALLENGE = CHALLENGE_BYTES.toString('base64url');
const ACTION_HASH = `sha256:${'a'.repeat(64)}`;
const ACTION_TYPE = 'large_payment_release';
const REVIEW_STARTED_AT = '2026-08-03T12:00:00.000Z';
const ISSUED_AT = '2026-08-03T12:00:10.000Z';
const SIGNOFF_ID = `sig_${'a'.repeat(32)}`;

const mocks = vi.hoisted(() => ({
  getGuardedClient: vi.fn(),
  getServiceClient: vi.fn(),
  authenticateRequest: vi.fn(),
  resolveEnrollmentBasis: vi.fn(),
  loadSignoffForSigning: vi.fn(),
  loadMobilePairingIdentityContext: vi.fn(),
  exchangePairingVerified: vi.fn(),
}));

vi.mock('@/lib/write-guard', () => ({
  getGuardedClient: (...args) => mocks.getGuardedClient(...args),
}));
vi.mock('@/lib/supabase', () => ({
  authenticateRequest: (...args) => mocks.authenticateRequest(...args),
  getServiceClient: (...args) => mocks.getServiceClient(...args),
}));
vi.mock('@/lib/logger.js', () => ({
  logger: { warn: vi.fn(), error: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));
vi.mock('@/lib/scim/directory-anchor.js', () => ({
  resolveEnrollmentBasis: (...args) => mocks.resolveEnrollmentBasis(...args),
}));
vi.mock('@/lib/webauthn-signoff', () => ({
  loadSignoffForSigning: (...args) => mocks.loadSignoffForSigning(...args),
}));
vi.mock('@/lib/signoff/quorum-session.js', () => ({ canAccept: () => ({ ok: true }) }));
vi.mock('@/lib/signoff/attestation-members.js', () => ({
  decisionToMember: () => ({}),
  decisionsToMembers: () => [],
}));
vi.mock('@/lib/rate-limit.js', () => ({
  checkRateLimit: async () => ({ allowed: true }),
  getClientIP: () => '203.0.113.7',
}));
vi.mock('@/lib/mobile/store.js', () => ({
  loadMobilePairingIdentityContext: (...args) => mocks.loadMobilePairingIdentityContext(...args),
  exchangePairingVerified: (...args) => mocks.exchangePairingVerified(...args),
  mobilePairingIdentityChallenge: () => CHALLENGE,
}));
// Real COSE->SPKI conversion; only the RP config and the context hash (the
// signoff challenge derivation, covered by its own tests) are pinned.
vi.mock('@/lib/webauthn', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/webauthn.js')>()),
  getRpConfig: () => ({ ...RP }),
  contextHashBytes: () => CHALLENGE_BYTES,
}));

const RegisterVerify = await import('../app/api/v1/approvers/webauthn/register-verify/route.js');
const ApproveWebAuthn = await import('../app/api/v1/signoffs/[signoffId]/approve-webauthn/route.js');
const MobileExchange = await import('../app/api/v1/mobile/pairings/exchange/route.js');
const { verifyMobilePasskeyRegistration } = await import('../lib/mobile/attestation.js');
const {
  createReleaseLockRegistrationOptions,
  verifyReleaseLockRegistration,
} = await import('../lib/release-lock/registration.js');
const {
  AGENT_ADOPTION_WEBAUTHN_CLAIM_BOUNDARY,
  agentAdoptionWebAuthnChallenge,
  buildAgentAdoptionAssertionContext,
  buildAgentAdoptionRegistrationContext,
  createAgentAdoptionAssertionOptions,
  createAgentAdoptionRegistrationOptions,
  verifyAgentAdoptionAssertion,
  verifyAgentAdoptionRegistration,
} = await import('../lib/agent-adoption/webauthn.js');
const AdoptRegisterOptions = await import('../app/api/adopt/sessions/[sessionId]/passkey/register/options/route.js');
const AdoptRegisterVerify = await import('../app/api/adopt/sessions/[sessionId]/passkey/register/verify/route.js');
const AdoptAssertOptions = await import('../app/api/adopt/sessions/[sessionId]/passkey/assert/options/route.js');
const AdoptAssertVerify = await import('../app/api/adopt/sessions/[sessionId]/passkey/assert/verify/route.js');

function jsonReq(body: unknown) {
  return { json: () => Promise.resolve(body ?? {}) } as any;
}

// ── Shared fixtures ────────────────────────────────────────────────────────

type Authenticator = ReturnType<typeof createSoftAuthenticator>;

/** The canonical good ceremony; each negative case bends exactly one field. */
function goodCeremony(overrides: Record<string, unknown> = {}) {
  return { challenge: CHALLENGE, origin: RP.origin, rpId: RP.rpID, flags: FLAG_UP | FLAG_UV, ...overrides };
}

const REGISTRATION_NEGATIVES: Array<[string, Record<string, unknown>, RegExp]> = [
  ['wrong origin', { origin: EVIL_ORIGIN }, /origin/i],
  ['wrong RP ID', { rpId: EVIL_RP_ID }, /RP ID/i],
  ['wrong challenge', { challenge: Buffer.from('another-ceremony').toString('base64url') }, /challenge/i],
  ['user verification absent (UP only)', { flags: FLAG_UP }, /user.*verif/i],
  ['wrong ceremony type', { clientData: { type: 'webauthn.get' } }, /type/i],
];

const ALGORITHM_NEGATIVES: Array<[string, () => Map<number | string, unknown>]> = [
  ['EdDSA (-8), which the v13 library default admitted', ed25519CoseKey],
  ['ML-DSA-44 (-48), which the v14 default offers first on PQC runtimes', mlDsa44CoseKey],
];

// v14 checks cross-origin client data only in verifyAuthenticationResponse,
// and there only when the browser reported topOrigin (Safari omits it).
// EP's offline verifiers refuse any crossOrigin === true, so every online
// call site refuses these before the library runs.
const CROSS_ORIGIN_REGISTRATIONS: Array<[string, Record<string, unknown>]> = [
  ['a framed enrollment (crossOrigin + an attacker topOrigin), which v14 never checks on registration', {
    clientData: { crossOrigin: true, topOrigin: EVIL_ORIGIN },
  }],
  ['a cross-origin registration with no topOrigin', { clientData: { crossOrigin: true } }],
  ['topOrigin without crossOrigin', { clientData: { topOrigin: EVIL_ORIGIN } }],
];
const CROSS_ORIGIN_ASSERTIONS: Array<[string, Record<string, unknown>]> = [
  ['crossOrigin: true with no topOrigin (the iframe shape v14 still admits)', { clientData: { crossOrigin: true } }],
  ['a non-boolean crossOrigin member', { clientData: { crossOrigin: 'true' } }],
];
const FORMAT_NEGATIVES: Array<[string, Record<string, unknown>, RegExp]> = [
  ['fmt none carrying an attestation statement', {
    fmt: 'none', attStmtOverride: new Map<number | string, unknown>([['alg', -7]]),
  }, /None attestation had unexpected attestation statement/],
  ['an attestation format outside the library allowlist', { fmt: 'emilia-self' }, /Unsupported Attestation Format/],
];

// ── 1. Registration: library options policy ───────────────────────────────

describe('registration options: EP pins ES256 independent of the v14 runtime-dependent default', () => {
  it('documents the v14 default EP refuses to inherit', async () => {
    const options = await generateRegistrationOptions({
      rpName: RP.rpName,
      rpID: RP.rpID,
      userName: 'probe',
    });
    const algs = options.pubKeyCredParams.map((p) => p.alg);
    // SimpleWebAuthn 14.2 adds ES384 to the default list. EP still offers ES256 only.
    const defaults = [-35, -8, -7, -257];
    expect(algs).toEqual(SettingsService.runtimeSupportsPQC() ? [-48, ...defaults] : defaults);
  });

  it('Release Lock registration options offer ES256 only, with UV required', async () => {
    const session = {
      lock_id: `rlk_${'a'.repeat(32)}`,
      role: 'customer',
      contact_binding_id: '11111111-1111-4111-8111-111111111111',
      expires_at: '2999-01-01T00:10:00.000Z',
      lock_expires_at: '2999-01-02T00:00:00.000Z',
    };
    const created = await createReleaseLockRegistrationOptions({
      session,
      existingCredentials: [{ credential_id: 'existing_credential_0001', transports: ['usb', 'nfc'] }],
      rpConfig: RP,
    });
    expect(created.options.pubKeyCredParams).toEqual([{ alg: -7, type: 'public-key' }]);
    expect(created.options.authenticatorSelection).toMatchObject({ userVerification: 'required' });
    expect(created.options.excludeCredentials).toEqual([
      { id: 'existing_credential_0001', type: 'public-key', transports: ['usb', 'nfc'] },
    ]);
  });
});

// ── 2. Registration: mobile passkey enrollment ─────────────────────────────

describe('verifyMobilePasskeyRegistration against the real verifier', () => {
  let authenticator: Authenticator;
  beforeEach(() => { authenticator = createSoftAuthenticator(); });

  function verify(response: unknown) {
    return verifyMobilePasskeyRegistration({
      response,
      expectedChallenge: CHALLENGE,
      expectedOrigin: RP.origin,
      expectedRPID: RP.rpID,
    });
  }

  it.each(['none', 'packed'] as const)('accepts an ES256, UV registration (fmt %s)', async (fmt) => {
    const result = await verify(authenticator.register({ ...goodCeremony(), fmt }));
    expect(result).toMatchObject({
      valid: true,
      algorithm: 'ES256',
      credential_id: authenticator.credentialId,
      public_key_spki: authenticator.spkiB64u,
      sign_count: 0,
      attestation_format: fmt,
    });
  });

  it.each(REGISTRATION_NEGATIVES)('refuses %s', async (_label, bend, reason) => {
    await expect(verify(authenticator.register(goodCeremony(bend)))).rejects.toThrow(reason);
  });

  it.each(ALGORITHM_NEGATIVES)('refuses %s', async (_label, key) => {
    await expect(verify(authenticator.register({ ...goodCeremony(), coseKeyOverride: key() as any })))
      .rejects.toThrow(/Unexpected public key alg/);
  });

  it.each(CROSS_ORIGIN_REGISTRATIONS)('refuses %s', async (_label, bend) => {
    await expect(verify(authenticator.register(goodCeremony(bend)))).rejects.toThrow(/cross-origin/i);
  });

  it.each(FORMAT_NEGATIVES)('refuses %s', async (_label, bend, reason) => {
    await expect(verify(authenticator.register({ ...goodCeremony(), ...bend } as any))).rejects.toThrow(reason);
  });

  it('refuses a P-384 key labelled ES256 after the library admits the label', async () => {
    await expect(verify(authenticator.register({ ...goodCeremony(), coseKeyOverride: p384KeyLabelledEs256() as any })))
      .rejects.toThrow(/COSE/);
  });
});

// ── 3. Registration: Release Lock passkey enrollment ──────────────────────

describe('verifyReleaseLockRegistration against the real verifier', () => {
  let authenticator: Authenticator;
  beforeEach(() => { authenticator = createSoftAuthenticator(); });

  const stored = { challenge: CHALLENGE, rp_id: RP.rpID, origin: RP.origin };

  it('accepts an ES256, UV registration and stores the P-256 SPKI', async () => {
    const result = await verifyReleaseLockRegistration({
      challenge: stored,
      attestation: authenticator.register(goodCeremony()),
      rpConfig: RP,
    });
    expect(result).toMatchObject({
      credentialId: authenticator.credentialId,
      publicKeySpki: authenticator.spkiB64u,
      publicKeyCose: authenticator.cosePublicKeyB64u,
      signCount: 0,
      transports: ['internal'],
      attestationFormat: 'none',
    });
  });

  it.each([...REGISTRATION_NEGATIVES.map(([l, b]) => [l, b] as const)])('refuses %s', async (_label, bend) => {
    await expect(verifyReleaseLockRegistration({
      challenge: stored,
      attestation: authenticator.register(goodCeremony(bend)),
      rpConfig: RP,
    })).rejects.toMatchObject({ status: 400, code: 'attestation_invalid' });
  });

  it.each(ALGORITHM_NEGATIVES)('refuses %s at the library gate', async (_label, key) => {
    await expect(verifyReleaseLockRegistration({
      challenge: stored,
      attestation: authenticator.register({ ...goodCeremony(), coseKeyOverride: key() as any }),
      rpConfig: RP,
    })).rejects.toMatchObject({ status: 400, code: 'attestation_invalid' });
  });

  it.each([...CROSS_ORIGIN_REGISTRATIONS, ...FORMAT_NEGATIVES.map(([l, b]) => [l, b] as [string, Record<string, unknown>])])(
    'refuses %s',
    async (_label, bend) => {
      await expect(verifyReleaseLockRegistration({
        challenge: stored,
        attestation: authenticator.register({ ...goodCeremony(), ...bend } as any),
        rpConfig: RP,
      })).rejects.toMatchObject({ status: 400, code: 'attestation_invalid' });
    },
  );

  it('refuses a P-384 key labelled ES256 after the library admits the label', async () => {
    await expect(verifyReleaseLockRegistration({
      challenge: stored,
      attestation: authenticator.register({ ...goodCeremony(), coseKeyOverride: p384KeyLabelledEs256() as any }),
      rpConfig: RP,
    })).rejects.toMatchObject({ status: 400, code: 'unsupported_credential_key' });
  });
});

// ── 4. Registration: Class-A approver enrollment route ────────────────────

function enrollmentClient() {
  const calls = { rpcs: [] as any[] };
  // Nobody of this organization is enrolled yet: what a further passkey needs is in
  // ./approver-passkey-confirmation.test.ts.
  const builder = (table: string) => {
    const b: any = {
      select: () => b,
      eq: () => b,
      is: () => b,
      order: () => b,
      limit: () => b,
      insert: async () => ({ error: null }),
      then: (resolve) => resolve({
        data: table === 'webauthn_challenges' ? [{ id: 'ch_1', challenge: CHALLENGE, expires_at: '2999-01-01T00:00:00.000Z' }] : [],
        error: null,
      }),
    };
    return b;
  };
  return {
    calls,
    client: {
      from: builder,
      rpc: vi.fn(async (name, params) => {
        calls.rpcs.push({ name, params });
        return {
          data: { credential_id: params.p_credential.credential_id, enrollment_basis: 'operator_attested' },
          error: null,
        };
      }),
    },
  };
}

describe('POST /api/v1/approvers/webauthn/register-verify against the real verifier', () => {
  let authenticator: Authenticator;
  let db: ReturnType<typeof enrollmentClient>;
  beforeEach(() => {
    authenticator = createSoftAuthenticator();
    db = enrollmentClient();
    mocks.getGuardedClient.mockReset().mockReturnValue(db.client);
    mocks.authenticateRequest.mockReset().mockResolvedValue({
      entity: { entity_id: 'ep_entity_acme', organization_id: 'org_acme' },
      permissions: ['approver.enroll'],
    });
    mocks.resolveEnrollmentBasis.mockReset().mockResolvedValue({
      basis: 'operator_attested',
      storedApproverId: 'cfo@acme.example',
      directoryUserId: null,
      hasDirectory: false,
    });
  });

  function post(attestation: unknown) {
    return RegisterVerify.POST(jsonReq({ approver_id: 'cfo@acme.example', attestation }));
  }

  it('enrolls an ES256, UV credential and stores the real COSE key and derived SPKI', async () => {
    const res = await post(authenticator.register(goodCeremony()));
    expect(res.status).toBe(201);
    expect(db.calls.rpcs).toHaveLength(1);
    expect(db.calls.rpcs[0].params.p_credential).toMatchObject({
      credential_id: authenticator.credentialId,
      public_key_cose: authenticator.cosePublicKeyB64u,
      public_key_spki: authenticator.spkiB64u,
      sign_count: 0,
      transports: ['internal'],
      attestation_fmt: 'none',
      key_class: 'A',
    });
  });

  it.each(REGISTRATION_NEGATIVES)('refuses %s without consuming the challenge', async (_label, bend, reason) => {
    const res = await post(authenticator.register(goodCeremony(bend)));
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.type).toContain('attestation_invalid');
    expect(body.detail).toMatch(reason);
    expect(db.calls.rpcs).toHaveLength(0);
  });

  it.each(ALGORITHM_NEGATIVES)('refuses %s without consuming the challenge', async (_label, key) => {
    const res = await post(authenticator.register({ ...goodCeremony(), coseKeyOverride: key() as any }));
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.type).toContain('attestation_invalid');
    expect(body.detail).toMatch(/Unexpected public key alg/);
    expect(db.calls.rpcs).toHaveLength(0);
  });

  it.each(CROSS_ORIGIN_REGISTRATIONS)('refuses %s without consuming the challenge', async (_label, bend) => {
    const res = await post(authenticator.register(goodCeremony(bend)));
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.type).toContain('attestation_invalid');
    expect(body.detail).toMatch(/cross-origin/i);
    expect(db.calls.rpcs).toHaveLength(0);
  });

  it.each(FORMAT_NEGATIVES)('refuses %s without consuming the challenge', async (_label, bend, reason) => {
    const res = await post(authenticator.register({ ...goodCeremony(), ...bend } as any));
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.type).toContain('attestation_invalid');
    expect(body.detail).toMatch(reason);
    expect(db.calls.rpcs).toHaveLength(0);
  });

  it('refuses a P-384 key labelled ES256 without consuming the challenge', async () => {
    const res = await post(authenticator.register({ ...goodCeremony(), coseKeyOverride: p384KeyLabelledEs256() as any }));
    expect(res.status).toBe(400);
    expect((await res.json()).type).toContain('unsupported_key');
    expect(db.calls.rpcs).toHaveLength(0);
  });
});

// ── 5. Authentication: Class-A signoff approval route ─────────────────────

function signoffClient({ signCount }: { signCount: number }) {
  const calls = { updates: [] as any[], inserts: [] as any[], rpcs: [] as any[] };
  const ceremony = buildCeremonyBinding({
    policy: signoffCeremonyPolicy(),
    phrase: signoffConfirmationPhrase(ACTION_TYPE, ACTION_HASH),
    reviewStartedAt: REVIEW_STARTED_AT,
  });
  let authenticator: Authenticator | null = null;
  function builder(table: string) {
    const state = { operation: 'select' };
    const b: any = {
      select: () => b,
      eq: () => b,
      is: () => b,
      in: () => b,
      order: () => b,
      limit: () => b,
      update(patch) { state.operation = 'update'; calls.updates.push({ table, patch }); return b; },
      insert(payload) { calls.inserts.push({ table, payload }); return Promise.resolve({ data: null, error: null }); },
      upsert() { return Promise.resolve({ data: null, error: null }); },
      single() { return Promise.resolve({ data: null, error: null }); },
      then(resolve) {
        if (table === 'webauthn_challenges') {
          if (state.operation === 'update') return resolve({ data: [{ id: 'ch_1' }], error: null });
          return resolve({
            data: [{
              id: 'ch_1',
              challenge: CHALLENGE,
              context: {
                action_hash: ACTION_HASH,
                display_hash: 'sha256:display',
                decision: 'approved',
                issued_at: ISSUED_AT,
                ceremony,
              },
              context_hash: 'sha256:context',
              expires_at: '2999-01-01T00:00:00.000Z',
            }],
            error: null,
          });
        }
        if (table === 'approver_credentials' && state.operation === 'select') {
          return resolve({
            data: [{
              credential_id: authenticator!.credentialId,
              public_key_cose: authenticator!.cosePublicKeyB64u,
              public_key_spki: authenticator!.spkiB64u,
              sign_count: signCount,
              transports: ['internal'],
              approver_id: 'cfo@example.com',
              approver_name: 'CFO',
              enrollment_basis: 'operator_attested',
              valid_from: null,
              valid_to: null,
              organization_id: 'org_1',
            }],
            error: null,
          });
        }
        return resolve({ data: [], error: null });
      },
    };
    return b;
  }
  return {
    calls,
    bind(a: Authenticator) { authenticator = a; },
    client: {
      from: builder,
      rpc: vi.fn(async (name, args) => {
        calls.rpcs.push({ name, args });
        return { data: { ok: true }, error: null };
      }),
    },
  };
}

// Each check with its authentication-side negative. The counter cases are
// evaluated against a stored sign_count of 5.
const AUTHENTICATION_NEGATIVES: Array<[string, Record<string, unknown>, RegExp]> = [
  ['wrong origin', { origin: EVIL_ORIGIN }, /origin "https:\/\/evil\.example"/],
  ['wrong RP ID', { rpId: EVIL_RP_ID }, /RP ID/],
  ['wrong challenge', { challenge: Buffer.from('another-ceremony').toString('base64url') }, /challenge/],
  ['user verification absent (UP only)', { flags: FLAG_UP }, /User verification required/],
  ['replayed counter (equal to stored)', { counter: 5 }, /counter value 5 was lower than expected 5/],
  ['rolled-back counter (below stored)', { counter: 3 }, /counter value 3 was lower than expected 5/],
  ['wrong ceremony type', { clientData: { type: 'webauthn.create' } }, /type/],
  ['a cross-origin iframe assertion (crossOrigin + topOrigin, new in v14)', {
    clientData: { crossOrigin: true, topOrigin: EVIL_ORIGIN },
  }, /cross-origin/],
  ['topOrigin without crossOrigin (spec violation, new in v14)', {
    clientData: { topOrigin: EVIL_ORIGIN },
  }, /top origin/],
];

describe('POST /api/v1/signoffs/:id/approve-webauthn against the real verifier', () => {
  let authenticator: Authenticator;
  beforeEach(() => {
    authenticator = createSoftAuthenticator();
    mocks.getGuardedClient.mockReset();
    mocks.loadSignoffForSigning.mockReset().mockResolvedValue({
      signoffId: SIGNOFF_ID,
      receiptId: `tr_${'b'.repeat(32)}`,
      organizationId: 'org_1',
      requestEvent: { after_state: { approver_id: 'cfo@example.com', required_assurance: 'A' } },
      createdState: { organization_id: 'org_1', action_type: ACTION_TYPE, action_hash: ACTION_HASH, required_assurance: 'A' },
      initiatorId: 'ep_entity_initiator',
      actionHash: ACTION_HASH,
      requestExpiresAt: '2999-01-01T00:00:00.000Z',
      alreadyDecided: false,
    });
  });

  async function approve(signCount: number, ceremonyOverrides: Record<string, unknown>) {
    const db = signoffClient({ signCount });
    db.bind(authenticator);
    mocks.getGuardedClient.mockReturnValue(db.client);
    const assertion = authenticator.assert(goodCeremony(ceremonyOverrides));
    const res = await ApproveWebAuthn.POST(
      jsonReq({ approver_id: 'cfo@example.com', decision: 'approved', assertion }),
      { params: Promise.resolve({ signoffId: SIGNOFF_ID }) },
    );
    return { res, db };
  }

  it('approves with a real assertion and forwards the new sign count', async () => {
    const { res, db } = await approve(5, { counter: 6 });
    expect(res.status).toBe(200);
    expect((await res.json())).toMatchObject({ decision: 'approved', key_class: 'A' });
    expect(db.calls.updates.find((u) => u.table === 'approver_credentials')?.patch).toEqual({ sign_count: 6 });
    expect(db.calls.inserts.find((i) => i.table === 'audit_events')?.payload.event_type).toBe('guard.signoff.approved');
  });

  it('keeps the counterless-authenticator rule: 0 after a stored 0 is accepted', async () => {
    const { res, db } = await approve(0, { counter: 0 });
    expect(res.status).toBe(200);
    expect(db.calls.updates.find((u) => u.table === 'approver_credentials')?.patch).toEqual({ sign_count: 0 });
  });

  it('accepts a same-origin assertion that states crossOrigin: false with no topOrigin', async () => {
    const { res } = await approve(5, { counter: 6, clientData: { crossOrigin: false } });
    expect(res.status).toBe(200);
  });

  it.each(AUTHENTICATION_NEGATIVES)('refuses %s and leaves challenge and counter untouched', async (_label, bend, reason) => {
    const { res, db } = await approve(5, { counter: 6, ...bend });
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.type).toContain('assertion_invalid');
    expect(body.detail).toMatch(reason);
    expect(db.calls.updates).toHaveLength(0);
    expect(db.calls.inserts).toHaveLength(0);
    expect(db.calls.rpcs).toHaveLength(0);
  });

  it.each(CROSS_ORIGIN_ASSERTIONS)('refuses %s and leaves challenge and counter untouched', async (_label, bend) => {
    const { res, db } = await approve(5, { counter: 6, ...bend });
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.type).toContain('assertion_invalid');
    expect(body.detail).toMatch(/cross-origin/i);
    expect(db.calls.updates).toHaveLength(0);
    expect(db.calls.inserts).toHaveLength(0);
    expect(db.calls.rpcs).toHaveLength(0);
  });

  it('refuses a tampered signature', async () => {
    const db = signoffClient({ signCount: 5 });
    db.bind(authenticator);
    mocks.getGuardedClient.mockReturnValue(db.client);
    const assertion = authenticator.assert(goodCeremony({ counter: 6 }));
    const sig = Buffer.from(assertion.response.signature, 'base64url');
    sig[sig.length - 1] ^= 0x01;
    assertion.response.signature = sig.toString('base64url');
    const res = await ApproveWebAuthn.POST(
      jsonReq({ approver_id: 'cfo@example.com', decision: 'approved', assertion }),
      { params: Promise.resolve({ signoffId: SIGNOFF_ID }) },
    );
    expect(res.status).toBe(400);
    expect(db.calls.updates).toHaveLength(0);
  });
});

// ── 6. Authentication: mobile pairing identity exchange ───────────────────

describe('POST /api/v1/mobile/pairings/exchange against the real verifier', () => {
  let authenticator: Authenticator;
  beforeEach(() => {
    authenticator = createSoftAuthenticator();
    mocks.getGuardedClient.mockReset().mockReturnValue({ service: true });
    mocks.exchangePairingVerified.mockReset().mockResolvedValue({
      ok: true,
      expires_at: '2999-01-01T00:00:00.000Z',
      approver_id: 'ep:approver:supervisor',
      profile_id: 'profile-1',
    });
  });

  async function exchange(signCount: number, ceremonyOverrides: Record<string, unknown>, assertion?: unknown) {
    mocks.loadMobilePairingIdentityContext.mockReset().mockResolvedValue({
      entityRef: 'entity-1',
      organizationId: 'org_1',
      approverId: 'ep:approver:supervisor',
      credential: {
        credential_id: authenticator.credentialId,
        public_key_cose: authenticator.cosePublicKeyB64u,
        sign_count: signCount,
        // An unknown stored hint is dropped, a known one kept (closed set).
        transports: ['internal', 'carrier-pigeon'],
      },
    });
    return MobileExchange.POST(new Request('https://www.emiliaprotocol.ai/api/v1/mobile/pairings/exchange', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        pairing_code: '2345-6789-ABCD',
        platform: 'ios',
        app_id: 'ai.emiliaprotocol.approver',
        identity_assertion: assertion ?? authenticator.assert(goodCeremony(ceremonyOverrides)),
      }),
    }) as any);
  }

  it('exchanges the code for a verified identity assertion and forwards the new sign count', async () => {
    const res = await exchange(5, { counter: 9 });
    expect(res.status).toBe(201);
    expect(mocks.exchangePairingVerified).toHaveBeenCalledWith({ service: true }, expect.objectContaining({
      credentialId: authenticator.credentialId,
      newSignCount: 9,
    }));
  });

  it.each(AUTHENTICATION_NEGATIVES)('refuses %s and never consumes the pairing', async (_label, bend) => {
    const res = await exchange(5, { counter: 9, ...bend });
    expect(res.status).toBe(400);
    expect((await res.json()).type).toContain('pairing_identity_invalid');
    expect(mocks.exchangePairingVerified).not.toHaveBeenCalled();
  });

  it.each(CROSS_ORIGIN_ASSERTIONS)('refuses %s and never consumes the pairing', async (_label, bend) => {
    const res = await exchange(5, { counter: 9, ...bend });
    expect(res.status).toBe(400);
    expect((await res.json()).type).toContain('pairing_identity_invalid');
    expect(mocks.exchangePairingVerified).not.toHaveBeenCalled();
  });

  it('refuses an assertion a second authenticator signed under the enrolled credential ID', async () => {
    const impostor = createSoftAuthenticator().assert(goodCeremony({ counter: 9 }));
    impostor.id = authenticator.credentialId;
    impostor.rawId = authenticator.credentialId;
    const res = await exchange(5, {}, impostor);
    expect(res.status).toBe(400);
    expect((await res.json()).type).toContain('pairing_identity_invalid');
    expect(mocks.exchangePairingVerified).not.toHaveBeenCalled();
  });
});

// ── 7. Authentication: the multi-origin form Release Lock uses ────────────

describe('verifyAuthenticationResponse with an allowed-origin list (Release Lock form)', () => {
  it('accepts a listed origin and refuses an unlisted one', async () => {
    const authenticator = createSoftAuthenticator();
    const verify = (origin: string) => verifyAuthenticationResponse({
      response: authenticator.assert(goodCeremony({ origin, counter: 2 })) as any,
      expectedChallenge: CHALLENGE,
      expectedOrigin: [RP.origin],
      expectedRPID: RP.rpID,
      credential: { id: authenticator.credentialId, publicKey: authenticator.cosePublicKey, counter: 1 },
      requireUserVerification: true,
    });
    await expect(verify(RP.origin)).resolves.toMatchObject({
      verified: true,
      authenticationInfo: { newCounter: 2, userVerified: true },
    });
    await expect(verify(EVIL_ORIGIN)).rejects.toThrow(/origin/i);
  });
});

// ── 8. Transport hints: EP keeps the closed set v14 stopped typing ────────

describe('WebAuthn transport allowlist', () => {
  it('is exactly the v13 AuthenticatorTransportFuture union', () => {
    expect([...WEBAUTHN_AUTHENTICATOR_TRANSPORTS]).toEqual([
      'ble', 'cable', 'hybrid', 'internal', 'nfc', 'smart-card', 'usb',
    ]);
    expect(Object.isFrozen(WEBAUTHN_AUTHENTICATOR_TRANSPORTS)).toBe(true);
  });

  it.each([
    ['internal', true],
    ['smart-card', true],
    ['carrier-pigeon', false],
    ['INTERNAL', false],
    ['', false],
    [null, false],
    [['usb'], false],
    [7, false],
  ])('classifies %j as %s', (value, expected) => {
    expect(isWebAuthnAuthenticatorTransport(value)).toBe(expected);
  });
});

// ── 9. Agent Adoption: options, registration and assertion ────────────────
//
// This call site derives its challenge from the ceremony context and hands it
// to the option generators. The library reads a string challenge as UTF-8 text
// and encodes it a second time, so the options have to be built from the bytes.
// The authenticator signs the challenge the options carry, as a browser does.

const ADOPTION_NOW = Date.parse('2030-01-01T00:01:00.000Z');
const ADOPTION_CONTEXT = Object.freeze({
  tenantId: 'tenant_public_demo',
  adoptionId: 'adoption_candidate_001',
  candidateDigest: `sha256:${'a'.repeat(64)}`,
  bondDigest: `sha256:${'b'.repeat(64)}`,
  bondPurpose: 'synthetic_agent_adoption_bond',
  nonce: 'adoption_nonce_1234567890abcdef',
  issuedAt: '2030-01-01T00:00:00.000Z',
  expiresAt: '2030-01-01T00:05:00.000Z',
  rpId: RP.rpID,
  origin: RP.origin,
});

/** What the library puts in the options when it is handed the string itself. */
const encodedTwice = (challenge: unknown) => ({
  challenge: Buffer.from(String(challenge), 'utf8').toString('base64url'),
});

describe('Agent Adoption ceremonies against the real library', () => {
  let authenticator: Authenticator;
  beforeEach(() => { authenticator = createSoftAuthenticator(); });

  function enrolled(overrides: Partial<AgentAdoptionCredentialMaterial> = {}): AgentAdoptionCredentialMaterial {
    return {
      claim_boundary: AGENT_ADOPTION_WEBAUTHN_CLAIM_BOUNDARY,
      algorithm: 'ES256',
      curve: 'P-256',
      credential_id: authenticator.credentialId,
      public_key_cose: authenticator.cosePublicKeyB64u,
      public_key_spki: authenticator.spkiB64u,
      transports: ['internal'],
      device_type: 'singleDevice',
      backed_up: false,
      sign_count: 0,
      counter_supported: false,
      rp_id: RP.rpID,
      origin: RP.origin,
      ...overrides,
    };
  }

  function registrationOptions(existingCredentials: Array<{ credential_id: string; transports: null }> = []) {
    const context = buildAgentAdoptionRegistrationContext(ADOPTION_CONTEXT);
    return createAgentAdoptionRegistrationOptions({ context, existingCredentials, now: ADOPTION_NOW });
  }

  function assertionOptions(credential: AgentAdoptionCredentialMaterial) {
    const context = buildAgentAdoptionAssertionContext(ADOPTION_CONTEXT);
    return createAgentAdoptionAssertionOptions({ context, credential, now: ADOPTION_NOW });
  }

  /** Bends one property of a good response; it is given the offered challenge. */
  type Bend = (challenge: unknown) => Record<string, unknown>;

  async function register(bend: Bend = () => ({})) {
    const ceremony = await registrationOptions();
    const { challenge } = ceremony.options;
    const attestation = authenticator.register(goodCeremony({ challenge, ...bend(challenge) }));
    return verifyAgentAdoptionRegistration({ ceremony, attestation, now: ADOPTION_NOW });
  }

  // The counter cases are evaluated against a stored sign_count of 5.
  async function assertPasskey(bend: Bend = () => ({})) {
    const credential = enrolled({ sign_count: 5, counter_supported: true });
    const ceremony = await assertionOptions(credential);
    const { challenge } = ceremony.options;
    const assertion = authenticator.assert(goodCeremony({ challenge, counter: 6, ...bend(challenge) }));
    return verifyAgentAdoptionAssertion({ ceremony, assertion, credential, now: ADOPTION_NOW });
  }

  it('registration options carry the challenge derived from the context', async () => {
    const { context, options } = await registrationOptions();
    expect(options.challenge).toBe(agentAdoptionWebAuthnChallenge(context));
  });

  it('assertion options carry the challenge derived from the context', async () => {
    const { context, options } = await assertionOptions(enrolled());
    expect(options.challenge).toBe(agentAdoptionWebAuthnChallenge(context));
  });

  // The service seals each ceremony as canonical JSON, which refuses undefined,
  // and the library returns undefined for the members its caller did not set.
  it('returns options the service can seal, also for a credential without transports', async () => {
    const registration = await registrationOptions([
      { credential_id: authenticator.credentialId, transports: null },
    ]);
    const assertion = await assertionOptions(enrolled({ transports: null }));
    expect(isCanonicalizable(registration.options)).toBe(true);
    expect(isCanonicalizable(assertion.options)).toBe(true);
  });

  it('enrolls the passkey that signed the offered challenge', async () => {
    await expect(register()).resolves.toEqual(enrolled());
  });

  it('accepts an assertion over the offered challenge and returns the new sign count', async () => {
    await expect(assertPasskey()).resolves.toMatchObject({
      credential_id: authenticator.credentialId,
      sign_count: 6,
      counter_supported: true,
    });
  });

  it('refuses either response when it signed the challenge encoded twice', async () => {
    await expect(register(encodedTwice)).rejects.toMatchObject({ code: 'registration_client_data_invalid' });
    await expect(assertPasskey(encodedTwice)).rejects.toMatchObject({ code: 'assertion_client_data_invalid' });
  });

  it.each([
    ...REGISTRATION_NEGATIVES.map(([label, bend]) => [label, bend] as const),
    ...CROSS_ORIGIN_REGISTRATIONS,
  ])('refuses a registration with %s', async (_label, bend) => {
    await expect(register(() => bend)).rejects.toMatchObject({
      code: expect.stringMatching(/^registration_(client_data_invalid|verification_failed)$/),
    });
  });

  it.each(ALGORITHM_NEGATIVES)('refuses a registration with %s', async (_label, key) => {
    await expect(register(() => ({ coseKeyOverride: key() })))
      .rejects.toMatchObject({ code: 'registration_verification_failed' });
  });

  it.each([
    ...AUTHENTICATION_NEGATIVES.map(([label, bend]) => [label, bend] as const),
    ...CROSS_ORIGIN_ASSERTIONS,
  ])('refuses an assertion with %s', async (_label, bend) => {
    await expect(assertPasskey(() => bend)).rejects.toMatchObject({
      code: expect.stringMatching(
        /^assertion_(client_data_invalid|rp_invalid|user_verification_required|counter_not_monotonic)$/,
      ),
    });
  });
});

const ADOPTION_SESSION_ID = '00000000-0000-4000-8000-000000000001';
const ADOPTION_SESSION_TOKEN = `eaa1_${'a'.repeat(64)}`;

/** The adoption RPCs, answering in the shapes the migration returns. */
function adoptionStore() {
  const session = {
    tenant_id: '00000000-0000-4000-8000-000000000002',
    adoption_id: ADOPTION_SESSION_ID,
    candidate_digest: `sha256:${'a'.repeat(64)}`,
    bond_digest: `sha256:${'b'.repeat(64)}`,
    operating_bond: { version: 'synthetic' },
    status: 'active',
    expires_at: '2999-01-01T00:00:00.000Z',
  };
  const challenge = (challengeToken: string) => ({
    tenant_id: session.tenant_id,
    adoption_id: session.adoption_id,
    candidate_digest: session.candidate_digest,
    bond_digest: session.bond_digest,
    bond_purpose: 'synthetic_agent_adoption_operating_bond_v1',
    challenge_token: challengeToken,
    issued_at: new Date(Date.now() - 1_000).toISOString(),
    expires_at: new Date(Date.now() + 60_000).toISOString(),
  });
  let credential: Record<string, unknown> | null = null;
  const answers: Record<string, (args: any) => unknown> = {
    read_agent_adoption_session: () => session,
    create_agent_adoption_registration_challenge: () => challenge(`ear1_${'c'.repeat(64)}`),
    complete_agent_adoption_registration: (args) => {
      credential = {
        claim_boundary: AGENT_ADOPTION_WEBAUTHN_CLAIM_BOUNDARY,
        ...Object.fromEntries([
          'algorithm', 'curve', 'credential_id', 'public_key_cose', 'public_key_spki', 'transports',
          'device_type', 'backed_up', 'sign_count', 'counter_supported', 'rp_id', 'origin',
        ].map((name) => [name, args[`p_${name}`]])),
      };
      return { credential_id: args.p_credential_id, registration_digest: args.p_registration_digest };
    },
    create_agent_adoption_assertion_challenge: () => ({ ...challenge(`eaa1c_${'d'.repeat(64)}`), credential }),
    complete_agent_adoption_assertion: (args) => ({
      bond_id: '00000000-0000-4000-8000-000000000003',
      adoption_id: session.adoption_id,
      bond_digest: session.bond_digest,
      operating_bond: session.operating_bond,
      assertion_observation: { assertion_digest: args.p_assertion_digest },
    }),
  };
  return { rpc: vi.fn(async (name: string, args: unknown) => ({ data: answers[name](args), error: null })) };
}

describe('POST /api/adopt/sessions/:id/passkey/* against the real library', () => {
  beforeEach(() => {
    vi.stubEnv('WEBAUTHN_RP_ID', RP.rpID);
    vi.stubEnv('WEBAUTHN_ORIGIN', RP.origin);
    mocks.getServiceClient.mockReset().mockReturnValue(adoptionStore());
  });
  afterEach(() => { vi.unstubAllEnvs(); });

  async function post(route: { POST: (request: any, context: any) => Promise<Response> }, body?: unknown) {
    const response = await route.POST(new Request(`${RP.origin}/api/adopt/sessions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${ADOPTION_SESSION_TOKEN}`, 'content-type': 'application/json' },
      body: JSON.stringify(body ?? {}),
    }), { params: Promise.resolve({ sessionId: ADOPTION_SESSION_ID }) });
    return { status: response.status, body: await response.json() };
  }

  it.each([
    ['reports its transports', ['internal']],
    // A browser without getTransports() leaves the member out of its response.
    ['reports no transports', undefined],
  ])('registers a passkey and asserts with it when the browser %s', async (_label, transports) => {
    const authenticator = createSoftAuthenticator();

    const registration = await post(AdoptRegisterOptions);
    expect(registration.status).toBe(200);
    const attestation = authenticator.register(goodCeremony({ challenge: registration.body.options.challenge }));
    const registered = await post(AdoptRegisterVerify, {
      ceremony_token: registration.body.ceremony_token,
      attestation: { ...attestation, response: { ...attestation.response, transports } },
    });
    expect(registered).toEqual({
      status: 201,
      body: { credential_id: authenticator.credentialId, registered: true },
    });

    const assertion = await post(AdoptAssertOptions, { credential_id: authenticator.credentialId });
    expect(assertion.status).toBe(200);
    const asserted = await post(AdoptAssertVerify, {
      ceremony_token: assertion.body.ceremony_token,
      assertion: authenticator.assert(goodCeremony({ challenge: assertion.body.options.challenge, counter: 1 })),
    });
    expect(asserted).toMatchObject({
      status: 200,
      body: { authority_state: 'asserted', passkey_registered: true, passkey_asserted: true },
    });
  });
});
