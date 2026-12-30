// SPDX-License-Identifier: Apache-2.0
//
// Unit tests for lib/guard-evidence-receipt.js — the builder that turns a
// GovGuard/FinGuard receipt's audit log into a signed, offline-verifiable
// EP-RECEIPT-v1 document. The headline assertion is the ROUND-TRIP: what this
// module signs, @emilia-protocol/verify accepts — and tamper breaks it.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import crypto from 'node:crypto';
import { verifyReceipt } from '../packages/verify/index.js';
import {
  signEvidenceReceipt,
  resolveReceiptStatus,
  getEvidenceSigningKeypair,
  canonicalize,
  _resetForTesting,
} from '../lib/guard-evidence-receipt.js';

vi.mock('@/lib/logger.js', () => ({
  logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));
vi.mock('../lib/logger.js', () => ({
  logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const ORIG_KEY = process.env.EP_COMMIT_SIGNING_KEY;
const ORIG_NODE_ENV = process.env.NODE_ENV;
const TEST_NOW = new Date('2026-04-26T00:03:00Z');

function canonicalAction(overrides = {}) {
  return {
    organization_id: 'org_1',
    actor_id: 'user_1',
    action_type: 'vendor_bank_account_change',
    target_resource_id: 'vendor:V1',
    before_state_hash: 'sha256:aaa',
    after_state_hash: 'sha256:bbb',
    policy_id: 'p1',
    policy_hash: 'sha256:ccc',
    nonce: 'nonce_1',
    expires_at: '2026-04-27T00:00:00Z',
    requested_at: '2026-04-26T00:00:00Z',
    ...overrides,
  };
}

function createdState(overrides = {}) {
  return {
    organization_id: 'org_1',
    audience: 'ep:org:org_1:production',
    action_type: 'vendor_bank_account_change',
    decision: 'allow_with_signoff',
    enforcement_mode: 'enforce',
    policy_id: 'p1',
    policy_hash: 'sha256:ccc',
    action_hash: 'sha256:ddd',
    before_state_hash: 'sha256:aaa',
    after_state_hash: 'sha256:bbb',
    signoff_required: true,
    expires_at: '2026-04-27T00:00:00Z',
    receipt_status: 'pending_signoff',
    canonical_action: canonicalAction(),
    ...overrides,
  };
}

const approvedEvent = {
  event_type: 'guard.signoff.approved',
  actor_id: 'approver_jane',
  created_at: '2026-04-26T00:01:00Z',
  after_state: { signoff_id: 'sig_1', approver_id: 'approver_jane', decided_at: '2026-04-26T00:01:00Z', key_class: 'C' },
};
const consumedEvent = {
  event_type: 'guard.trust_receipt.consumed',
  after_state: { consumed_at: '2026-04-26T00:02:00Z', consumed_by_system: 'svc', execution_reference_id: 'exec_1' },
  created_at: '2026-04-26T00:02:00Z',
};

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(TEST_NOW);
  _resetForTesting();
  // Stable, known seed so the round-trip is deterministic.
  process.env.EP_COMMIT_SIGNING_KEY = crypto.randomBytes(32).toString('base64');
  process.env.NODE_ENV = 'test';
});

afterEach(() => {
  vi.useRealTimers();
  if (ORIG_KEY === undefined) delete process.env.EP_COMMIT_SIGNING_KEY;
  else process.env.EP_COMMIT_SIGNING_KEY = ORIG_KEY;
  process.env.NODE_ENV = ORIG_NODE_ENV;
  _resetForTesting();
});

describe('canonicalize', () => {
  it('sorts keys recursively and is byte-identical to the verifier', () => {
    expect(canonicalize({ b: 1, a: { d: 2, c: 3 } })).toBe('{"a":{"c":3,"d":2},"b":1}');
    expect(canonicalize([3, 1, 2])).toBe('[3,1,2]');
    expect(canonicalize(null)).toBe('null');
  });

  it('refuses state a signature cannot cover without invoking accessors', () => {
    let getterCalls = 0;
    const accessor = {};
    Object.defineProperty(accessor, 'amount', {
      enumerable: true,
      get() {
        getterCalls += 1;
        return 200;
      },
    });
    const hidden = {};
    Object.defineProperty(hidden, 'hidden', { value: 'not-signed', enumerable: false });
    const symbolic = { amount: 200 };
    Object.defineProperty(symbolic, Symbol('hidden'), { value: 'not-signed' });
    const sparse = new Array(2);
    sparse[1] = 'present';
    const extended = ['present'];
    extended.extra = 'not-signed';

    for (const candidate of [
      new Date('2026-01-01T00:00:00.000Z'),
      new Map([['amount', 200]]),
      hidden,
      symbolic,
      accessor,
      sparse,
      extended,
    ]) {
      expect(() => canonicalize(candidate)).toThrow(/canonicalization profile/);
    }
    expect(getterCalls).toBe(0);
  });
});

describe('resolveReceiptStatus', () => {
  it('consumed wins', () => {
    expect(resolveReceiptStatus(createdState(), { approved: approvedEvent, consumed: consumedEvent })).toBe('consumed');
  });
  it('approved (no consume) → approved_pending_consume', () => {
    expect(resolveReceiptStatus(createdState(), { approved: approvedEvent })).toBe('approved_pending_consume');
  });
  it('rejected → rejected', () => {
    expect(resolveReceiptStatus(createdState(), { rejected: {} })).toBe('rejected');
  });
  it('no-signoff non-deny decision → approved_pending_consume', () => {
    expect(resolveReceiptStatus(createdState({ signoff_required: false, decision: 'allow' }), {})).toBe('approved_pending_consume');
  });
  it('deny → denied', () => {
    expect(resolveReceiptStatus(createdState({ signoff_required: false, decision: 'deny' }), {})).toBe('denied');
  });
  it('observed hard deny remains denied even after a consume event', () => {
    expect(resolveReceiptStatus(createdState({
      signoff_required: false,
      decision: 'observe',
      observed_decision: 'deny',
      enforcement_mode: 'observe',
    }), { consumed: consumedEvent })).toBe('denied');
  });
  it('legacy observe state without the real verdict is indeterminate', () => {
    expect(resolveReceiptStatus(createdState({
      signoff_required: false,
      decision: 'observe',
      enforcement_mode: 'observe',
    }), {})).toBe('indeterminate');
  });
  it('observed signoff-required verdict remains non-authoritative telemetry', () => {
    expect(resolveReceiptStatus(createdState({
      decision: 'observe',
      observed_decision: 'allow_with_signoff',
      enforcement_mode: 'observe',
    }), {})).toBe('observed');
  });
  it('pending falls through to receipt_status', () => {
    expect(resolveReceiptStatus(createdState(), {})).toBe('pending_signoff');
  });
  it('an unused approval expires at the receipt boundary', () => {
    expect(resolveReceiptStatus(
      createdState(),
      { approved: approvedEvent },
      { now: '2026-04-27T00:00:00Z' },
    )).toBe('expired');
  });
  it('consumption completed before expiry remains historical evidence after expiry', () => {
    expect(resolveReceiptStatus(
      createdState(),
      { approved: approvedEvent, consumed: consumedEvent },
      { now: '2026-05-27T00:00:00Z' },
    )).toBe('consumed');
  });
  it('a consume event at or after expiry is not a positive terminal state', () => {
    const lateConsume = {
      ...consumedEvent,
      created_at: '2026-04-27T00:00:00Z',
      after_state: { ...consumedEvent.after_state, consumed_at: '2026-04-27T00:00:00Z' },
    };
    expect(resolveReceiptStatus(
      createdState(),
      { approved: approvedEvent, consumed: lateConsume },
      { now: '2026-05-27T00:00:00Z' },
    )).toBe('expired');
  });
  it('malformed or absent expiry fails closed', () => {
    expect(resolveReceiptStatus(createdState({ expires_at: 'not-a-time' }), { approved: approvedEvent }))
      .toBe('expired');
    expect(resolveReceiptStatus(createdState({ expires_at: null }), { approved: approvedEvent }))
      .toBe('expired');
  });
});

describe('signEvidenceReceipt — honesty gate (returns null, fabricates nothing)', () => {
  const args = (over = {}) => ({ receiptId: 'tr_1', base: createdState(), approved: null, rejected: null, consumed: null, issuedAt: '2026-04-26T00:00:00Z', ...over });

  it('null base → null', () => {
    expect(signEvidenceReceipt({ ...args(), base: null })).toBeNull();
  });
  it('pending (no approval/consume) → null', () => {
    expect(signEvidenceReceipt(args())).toBeNull();
  });
  it('rejected → null', () => {
    expect(signEvidenceReceipt(args({ rejected: {} }))).toBeNull();
  });
  it('denied → null', () => {
    expect(signEvidenceReceipt(args({ base: createdState({ signoff_required: false, decision: 'deny' }) }))).toBeNull();
  });
  it('observed hard deny stays unsigned even if a historical consume event exists', () => {
    expect(signEvidenceReceipt(args({
      base: createdState({
        signoff_required: false,
        decision: 'observe',
        observed_decision: 'deny',
        enforcement_mode: 'observe',
      }),
      consumed: consumedEvent,
    }))).toBeNull();
  });
  it('legacy observe receipts without observed_decision stay unsigned', () => {
    expect(signEvidenceReceipt(args({
      base: createdState({
        signoff_required: false,
        decision: 'observe',
        enforcement_mode: 'observe',
      }),
      consumed: consumedEvent,
    }))).toBeNull();
  });
  it('approved but missing canonical_action → null (no re-describing)', () => {
    const base = createdState();
    delete base.canonical_action;
    expect(signEvidenceReceipt(args({ base, approved: approvedEvent }))).toBeNull();
  });

  it('approved but unused after expiry → null', () => {
    vi.setSystemTime('2026-04-27T00:00:00Z');
    expect(signEvidenceReceipt(args({
      approved: approvedEvent,
    }))).toBeNull();
  });

  it('consumed inside the window remains signable as historical evidence after expiry', () => {
    vi.setSystemTime('2026-05-27T00:00:00Z');
    const out = signEvidenceReceipt(args({
      approved: approvedEvent,
      consumed: consumedEvent,
    }));
    expect(out).not.toBeNull();
    expect(out.document.payload.authorization.status).toBe('consumed');
    expect(verifyReceipt(out.document, out.public_key).valid).toBe(true);
  });

  it('a consume event outside the receipt window is never signed', () => {
    vi.setSystemTime('2026-05-27T00:00:00Z');
    const lateConsume = {
      ...consumedEvent,
      created_at: '2026-04-27T00:00:00Z',
      after_state: { ...consumedEvent.after_state, consumed_at: '2026-04-27T00:00:00Z' },
    };
    expect(signEvidenceReceipt(args({
      approved: approvedEvent,
      consumed: lateConsume,
    }))).toBeNull();
  });

  it('approved but non-canonical action state → null without invoking accessors', () => {
    let getterCalls = 0;
    const unsafeAction = canonicalAction();
    Object.defineProperty(unsafeAction, 'hidden', {
      enumerable: true,
      get() {
        getterCalls += 1;
        return 'not-signed';
      },
    });
    expect(signEvidenceReceipt(args({
      base: createdState({ canonical_action: unsafeAction }),
      approved: approvedEvent,
    }))).toBeNull();
    expect(getterCalls).toBe(0);
  });
});

describe('signEvidenceReceipt — signs + round-trip verifies under packages/verify', () => {
  it('approved+consumed receipt verifies offline', () => {
    const out = signEvidenceReceipt({
      receiptId: 'tr_1',
      base: createdState(),
      approved: approvedEvent,
      rejected: null,
      consumed: consumedEvent,
      issuedAt: '2026-04-26T00:00:00Z',
    });
    expect(out).not.toBeNull();
    expect(out.document['@version']).toBe('EP-RECEIPT-v1');
    expect(out.document.signature.key_class).toBe('C');
    expect(out.document.payload.authorization.status).toBe('consumed');
    expect(out.document.payload.authorization.approver_id).toBe('approver_jane');

    const result = verifyReceipt(out.document, out.public_key);
    expect(result.valid).toBe(true);
    expect(result.checks.signature).toBe(true);
  });

  it('approved-pending-consume receipt verifies offline', () => {
    const out = signEvidenceReceipt({
      receiptId: 'tr_2',
      base: createdState(),
      approved: approvedEvent,
      rejected: null,
      consumed: null,
      issuedAt: '2026-04-26T00:00:00Z',
    });
    expect(out).not.toBeNull();
    expect(out.document.payload.authorization.status).toBe('approved_pending_consume');
    expect(verifyReceipt(out.document, out.public_key).valid).toBe(true);
  });

  it('keeps even an observed allow outside authority-positive signed states', () => {
    const out = signEvidenceReceipt({
      receiptId: 'tr_observe_allow',
      base: createdState({
        signoff_required: false,
        decision: 'observe',
        observed_decision: 'allow',
        enforcement_mode: 'observe',
      }),
      approved: null,
      rejected: null,
      consumed: null,
      issuedAt: '2026-04-26T00:00:00Z',
    });
    expect(out).toBeNull();
  });

  it('tampering any nested field breaks the signature', () => {
    const out = signEvidenceReceipt({
      receiptId: 'tr_3', base: createdState(), approved: approvedEvent, rejected: null, consumed: consumedEvent, issuedAt: '2026-04-26T00:00:00Z',
    });
    const tampered = JSON.parse(JSON.stringify(out.document));
    tampered.payload.claim.canonical_action.before_state_hash = 'sha256:evil';
    expect(verifyReceipt(tampered, out.public_key).valid).toBe(false);
  });

  it('wrong public key fails verification', () => {
    const out = signEvidenceReceipt({
      receiptId: 'tr_4', base: createdState(), approved: approvedEvent, rejected: null, consumed: consumedEvent, issuedAt: '2026-04-26T00:00:00Z',
    });
    const { publicKey } = crypto.generateKeyPairSync('ed25519');
    const otherKey = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
    expect(verifyReceipt(out.document, otherKey).valid).toBe(false);
  });
});

describe('a receipt that needs more than one person', () => {
  const second = {
    ...approvedEvent,
    actor_id: 'approver_joe',
    created_at: '2026-04-26T00:02:30Z',
    after_state: { signoff_id: 'sig_2', approver_id: 'approver_joe', decided_at: '2026-04-26T00:02:30Z', key_class: 'A' },
  };
  const quorumPolicy = {
    mode: 'threshold',
    required: 2,
    approvers: [{ role: 'finance', approver: 'approver_jane' }, { role: 'audit', approver: 'approver_joe' }],
  };
  // The shape of lib/guard-approvals.ts's verdict.
  const verdict = (counted, satisfied) => ({
    satisfied, required: 2, counted, refusal: null, undetermined: false, registryBindings: [], authorityFacts: null,
  });
  const sign = (base, approval, over = {}) => signEvidenceReceipt({
    receiptId: 'tr_5', base, approved: approvedEvent, rejected: null, consumed: null, issuedAt: '2026-04-26T00:00:00Z', approval, ...over,
  });

  describe.each([
    ['two people', { signoff_tier: 'dual' }],
    ['a quorum', { quorum_policy: quorumPolicy }],
    ['a quorum for an action the policy alone would allow', { quorum_policy: quorumPolicy, signoff_required: false, decision: 'allow' }],
  ])('%s', (_label, requirement) => {
    const base = createdState(requirement);

    it.each([
      ['the caller brings no verdict', undefined, approvedEvent],
      ['one of two approved', verdict([approvedEvent], false), approvedEvent],
      ['nobody approved', verdict([], false), null],
    ])('is pending and unsigned while %s', (_case, approval, approved) => {
      expect(resolveReceiptStatus(base, { approved, approval })).toBe('pending_signoff');
      expect(sign(base, approval, { approved })).toBeNull();
    });

    it('is not signed when it was consumed with fewer approvals than it asked for', () => {
      const consumed = { consumed: consumedEvent };
      expect(resolveReceiptStatus(base, { approved: approvedEvent, approval: verdict([approvedEvent], false), ...consumed })).toBe('consumed');
      expect(sign(base, verdict([approvedEvent], false), consumed)).toBeNull();
      expect(resolveReceiptStatus(base, { approval: verdict([], false), ...consumed })).toBe('indeterminate');
      expect(sign(base, verdict([], false), { approved: null, ...consumed })).toBeNull();
    });

    it('is signed for everyone who approved once the requirement is met', () => {
      const out = sign(base, verdict([approvedEvent, second], true));
      expect(verifyReceipt(out.document, out.public_key).valid).toBe(true);
      expect(out.document.payload.authorization).toMatchObject({
        status: 'approved_pending_consume',
        approver_id: 'approver_jane',
        approved_at: '2026-04-26T00:01:00Z',
        approver_key_class: 'C',
        approvals_required: 2,
        approvals: [
          { approver_id: 'approver_jane', approved_at: '2026-04-26T00:01:00Z', approver_key_class: 'C' },
          { approver_id: 'approver_joe', approved_at: '2026-04-26T00:02:30Z', approver_key_class: 'A' },
        ],
      });
      expect(out.document.payload.authorization.quorum_policy).toEqual(requirement.quorum_policy);
    });

    it('was approved when the last of them approved', () => {
      const late = { ...second, created_at: '2026-04-27T00:00:00Z' };
      expect(resolveReceiptStatus(base, { approved: approvedEvent, approval: verdict([approvedEvent, late], true) })).toBe('expired');
      const beforeCreation = { ...second, created_at: '2026-04-25T00:00:00Z', after_state: { ...second.after_state, decided_at: undefined } };
      expect(sign(base, verdict([approvedEvent, beforeCreation], true))).toBeNull();
    });
  });

  it('names the one approval of a one-person receipt in the same place', () => {
    const { document } = sign(createdState(), undefined);
    expect(document.payload.authorization).toMatchObject({
      approvals_required: 1,
      approvals: [{ approver_id: 'approver_jane', approved_at: '2026-04-26T00:01:00Z', approver_key_class: 'C' }],
    });
    expect(document.payload.authorization).not.toHaveProperty('quorum_policy');
  });
});

describe('getEvidenceSigningKeypair', () => {
  it('throws on a non-32-byte seed', () => {
    _resetForTesting();
    process.env.EP_COMMIT_SIGNING_KEY = Buffer.from('too short').toString('base64');
    expect(() => getEvidenceSigningKeypair()).toThrow(/32-byte/);
  });

  it('caches the keypair across calls', () => {
    const a = getEvidenceSigningKeypair();
    const b = getEvidenceSigningKeypair();
    expect(a).toBe(b);
  });

  it('returns null in production when no signing key is configured (fail closed)', () => {
    _resetForTesting();
    delete process.env.EP_COMMIT_SIGNING_KEY;
    process.env.NODE_ENV = 'production';
    expect(getEvidenceSigningKeypair()).toBeNull();
  });

  it('generates an ephemeral key in dev/test when none configured (round-trip still works)', () => {
    _resetForTesting();
    delete process.env.EP_COMMIT_SIGNING_KEY;
    process.env.NODE_ENV = 'test';
    const kp = getEvidenceSigningKeypair();
    expect(kp).not.toBeNull();
    expect(typeof kp.publicKeySpkiB64u).toBe('string');
  });
});
