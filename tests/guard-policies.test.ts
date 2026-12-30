/**
 * EP Guard Policies — pure-function unit tests.
 * @license Apache-2.0
 *
 * Covers lib/guard-policies.js:
 *   - evaluateGuardPolicy() — every branch from MD §4.4
 *   - applyEnforcementMode() — observe / warn / enforce transforms
 *   - hashCanonicalAction() — deterministic, sorted-keys, tampering detected
 */

import { describe, it, expect } from 'vitest';
import {
  evaluateGuardPolicy,
  applyEnforcementMode,
  buildInitiatorAttestation,
  hashCanonicalAction,
  computeGuardPolicyHash,
  guardPolicyContentHash,
  isKnownGuardAction,
  GUARD_POLICY_CONTENT,
  ATTESTATION_STATEMENT_MAX,
  GUARD_DECISIONS,
  GUARD_ACTION_TYPES,
  ENFORCEMENT_MODES,
} from '../lib/guard-policies.js';

// ─── evaluateGuardPolicy ──────────────────────────────────────────────────

describe('evaluateGuardPolicy: hard-deny risk flags', () => {
  it('denies on impossible_travel regardless of action_type', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'caseworker',
      actionType: GUARD_ACTION_TYPES.BENEFIT_BANK_ACCOUNT_CHANGE,
      targetChangedFields: [],
      riskFlags: ['impossible_travel'],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.DENY);
    expect(r.signoffRequired).toBe(false);
    expect(r.reasons.join(' ')).toMatch(/impossible travel/i);
  });

  it('denies on known_compromised_device', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'caseworker',
      actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
      targetChangedFields: [],
      riskFlags: ['known_compromised_device'],
      authStrength: 'mfa',
      amount: 500,
    });
    expect(r.decision).toBe(GUARD_DECISIONS.DENY);
    expect(r.signoffRequired).toBe(false);
  });

  it('hard-deny short-circuits before money-destination check', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.VENDOR_BANK_ACCOUNT_CHANGE,
      targetChangedFields: ['bank_account'],
      riskFlags: ['impossible_travel'],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.DENY);
  });
});

describe('evaluateGuardPolicy: money-destination changes', () => {
  it('requires signoff on bank_account change', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'caseworker',
      actionType: GUARD_ACTION_TYPES.BENEFIT_BANK_ACCOUNT_CHANGE,
      targetChangedFields: ['bank_account'],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.signoffRequired).toBe(true);
  });

  it('requires signoff on routing_number change', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.VENDOR_BANK_ACCOUNT_CHANGE,
      targetChangedFields: ['routing_number'],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
  });

  it('requires signoff on iban change', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.BENEFICIARY_CREATION,
      targetChangedFields: ['iban'],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.signoffRequired).toBe(true);
  });

  it('requires signoff on swift_bic change', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.BENEFICIARY_CREATION,
      targetChangedFields: ['swift_bic'],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.signoffRequired).toBe(true);
  });

  it('requires signoff on beneficiary_name change', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.VENDOR_BANK_ACCOUNT_CHANGE,
      targetChangedFields: ['beneficiary_name'],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.signoffRequired).toBe(true);
  });

  it('does NOT require signoff on non-money-destination fields', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'caseworker',
      actionType: GUARD_ACTION_TYPES.BENEFIT_ADDRESS_CHANGE,
      targetChangedFields: ['display_name'],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW);
    expect(r.signoffRequired).toBe(false);
  });

  it('requires Class-A signoff on benefit address/contact routing changes', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'caseworker',
      actionType: GUARD_ACTION_TYPES.BENEFIT_ADDRESS_CHANGE,
      targetChangedFields: ['mailing_address'],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.signoffRequired).toBe(true);
    expect(r.requiredAssurance).toBe('A');
  });
});

describe('evaluateGuardPolicy: large-payment threshold', () => {
  it('requires signoff on payment >= $50,000', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
      targetChangedFields: [],
      amount: 50_000,
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
  });

  it('requires signoff on payment > $50,000', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
      targetChangedFields: [],
      amount: 250_000,
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
  });

  it('tiers $50K–$1M as a single accountable signoff', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1', actorId: 'user_1', actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
      targetChangedFields: [], amount: 250_000, riskFlags: [], authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.signoffTier).toBe('single');
  });

  it('escalates >= $1,000,000 to dual authorization', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1', actorId: 'user_1', actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
      targetChangedFields: [], amount: 1_400_000, riskFlags: [], authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.signoffTier).toBe('dual');
  });

  it('floors a payment < $50,000 to signoff (no bare-allow below threshold)', () => {
    // Hardened behavior: a sub-$50k payment release is still money movement, so
    // the mint-time key-class floor escalates the would-be bare ALLOW to
    // allow_with_signoff + Class-A. The amount does NOT reach the $50k single
    // tier, so no signoffTier is set — this isolates the floor (not the
    // threshold rule) as the escalation source.
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
      targetChangedFields: [],
      amount: 49_999,
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.signoffRequired).toBe(true);
    expect(r.requiredAssurance).toBe('A');
    expect(r.signoffTier).toBeUndefined(); // below the $50k threshold tier
  });

  it('floors a payment with an undefined amount to signoff (fail-closed, never defaults to allow)', () => {
    // Hardened behavior: a payment release with no amount must not fall through
    // to a bare ALLOW. The threshold rule finds no tier, so the key-class floor
    // catches it and escalates to allow_with_signoff + Class-A.
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
      targetChangedFields: [],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.signoffRequired).toBe(true);
    expect(r.requiredAssurance).toBe('A');
    expect(r.signoffTier).toBeUndefined(); // no amount → no threshold tier
  });
});

describe('evaluateGuardPolicy: action-type-specific gates', () => {
  it('requires signoff on AI-agent payment action regardless of amount', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'agent_1',
      actorRole: 'agent',
      actionType: GUARD_ACTION_TYPES.AI_AGENT_PAYMENT_ACTION,
      targetChangedFields: [],
      amount: 100,
      riskFlags: [],
      authStrength: 'service_account',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.reasons.join(' ')).toMatch(/ai-agent/i);
  });

  it('requires signoff on caseworker_override', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'caseworker',
      actionType: GUARD_ACTION_TYPES.CASEWORKER_OVERRIDE,
      targetChangedFields: [],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
  });

  it('requires signoff on GovGuard vendor payment-destination changes even when fields are omitted', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.GOV_VENDOR_PAYMENT_DESTINATION_CHANGE,
      targetChangedFields: [],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.requiredAssurance).toBe('A');
  });

  it('requires signoff on GovGuard disbursement releases and escalates >= $1M to dual', () => {
    const single = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'treasury',
      actionType: GUARD_ACTION_TYPES.GOV_DISBURSEMENT_RELEASE,
      targetChangedFields: [],
      amount: 10_000,
      riskFlags: [],
      authStrength: 'mfa',
    });
    const dual = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'treasury',
      actionType: GUARD_ACTION_TYPES.GOV_DISBURSEMENT_RELEASE,
      targetChangedFields: [],
      amount: 1_000_000,
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(single.signoffTier).toBe('single');
    expect(single.requiredAssurance).toBe('A');
    expect(dual.signoffTier).toBe('dual');
  });

  it('requires signoff on grant disbursement, provider enrollment, and eligibility override', () => {
    for (const actionType of [
      GUARD_ACTION_TYPES.GOV_GRANT_DISBURSEMENT,
      GUARD_ACTION_TYPES.GOV_PROVIDER_ENROLLMENT_CHANGE,
      GUARD_ACTION_TYPES.GOV_ELIGIBILITY_OVERRIDE,
    ]) {
      const r = evaluateGuardPolicy({
        organizationId: 'org_1',
        actorId: 'user_1',
        actorRole: 'program_integrity',
        actionType,
        targetChangedFields: [],
        amount: 1,
        riskFlags: [],
        authStrength: 'mfa',
      });
      expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
      expect(r.requiredAssurance).toBe('A');
    }
  });

  it('requires Class-A Accountable Signoff for every policy rollout activation', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'operator_1',
      actorRole: 'administrator',
      actionType: GUARD_ACTION_TYPES.POLICY_ROLLOUT,
      targetChangedFields: [],
      riskFlags: [],
      authStrength: 'phishing_resistant_mfa',
    });

    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.signoffRequired).toBe(true);
    expect(r.requiredAssurance).toBe('A');
    expect(r.reasons.join(' ')).toMatch(/policy rollout/i);
  });
});

describe('evaluateGuardPolicy: default-allow', () => {
  it('allows benign action_type with no risk flags and no money-destination', () => {
    const r = evaluateGuardPolicy({
      organizationId: 'org_1',
      actorId: 'user_1',
      actorRole: 'caseworker',
      actionType: GUARD_ACTION_TYPES.BENEFIT_ADDRESS_CHANGE,
      targetChangedFields: ['display_name'],
      riskFlags: [],
      authStrength: 'mfa',
    });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW);
    expect(r.signoffRequired).toBe(false);
  });
});

// ─── What a request says about its changed fields ─────────────────────────
//
// The list of changed fields is written by the caller. This table pins, for
// EVERY action type, what happens when that list is missing, empty, or names a
// field the engine does not know. An action type without a line here fails the
// first test, so nobody can add one without deciding these three cases.
const PERSON = 'person with a passkey';
const CHANGED_FIELD_TABLE: Record<string, { missing: string; empty: string; unknown: string }> = {
  benefit_bank_account_change: { missing: PERSON, empty: PERSON, unknown: PERSON },
  benefit_address_change: { missing: PERSON, empty: PERSON, unknown: PERSON },
  caseworker_override: { missing: PERSON, empty: PERSON, unknown: PERSON },
  'gov.vendor_payment_destination_change': { missing: PERSON, empty: PERSON, unknown: PERSON },
  'gov.disbursement_release': { missing: PERSON, empty: PERSON, unknown: PERSON },
  'gov.grant_disbursement': { missing: PERSON, empty: PERSON, unknown: PERSON },
  'gov.provider_enrollment_change': { missing: PERSON, empty: PERSON, unknown: PERSON },
  'gov.eligibility_override': { missing: PERSON, empty: PERSON, unknown: PERSON },
  vendor_bank_account_change: { missing: PERSON, empty: PERSON, unknown: PERSON },
  beneficiary_creation: { missing: PERSON, empty: PERSON, unknown: PERSON },
  large_payment_release: { missing: PERSON, empty: PERSON, unknown: PERSON },
  ai_agent_payment_action: { missing: PERSON, empty: PERSON, unknown: PERSON },
  policy_rollout: { missing: PERSON, empty: PERSON, unknown: PERSON },
};

function outcome(input: Record<string, unknown>): string {
  const r = evaluateGuardPolicy(input as never);
  if (r.decision === GUARD_DECISIONS.ALLOW_WITH_SIGNOFF && r.signoffRequired && r.requiredAssurance === 'A') return PERSON;
  return `${r.decision}, signoffRequired=${r.signoffRequired}, assurance=${r.requiredAssurance ?? 'none'}`;
}

describe('evaluateGuardPolicy: the changed-field list cannot talk the policy down', () => {
  it('has a line for every action type', () => {
    expect(Object.keys(CHANGED_FIELD_TABLE).sort()).toEqual(Object.values(GUARD_ACTION_TYPES).sort());
  });

  it.each(Object.entries(CHANGED_FIELD_TABLE))('%s: missing, empty and unknown list', (actionType, expected) => {
    expect({
      missing: outcome({ actionType }),
      empty: outcome({ actionType, targetChangedFields: [] }),
      unknown: outcome({ actionType, targetChangedFields: ['account_number'] }),
    }).toEqual(expected);
  });

  it('holds a vendor bank-account change for a person whatever the amount or field names', () => {
    const actionType = GUARD_ACTION_TYPES.VENDOR_BANK_ACCOUNT_CHANGE;
    for (const amount of [undefined, 0, 1, 5_000_000]) {
      for (const targetChangedFields of [undefined, [], ['display_name'], ['Bank_Account'], ['bank_account']]) {
        expect(outcome({ actionType, amount, targetChangedFields })).toBe(PERSON);
      }
    }
  });

  it('needs a person for an action type it has no rule for, however harmless the rest looks', () => {
    const names = [
      'authorized_signer_change', 'credit_limit_change', 'read_balance', '', undefined, null, 7,
      // Close to a known one is not known.
      'vendor_bank_acount_change', 'Benefit_Address_Change', ' benefit_address_change', 'benefit_address_change ', 'benefit-address-change',
      // Names every object has.
      'constructor', 'toString', '__proto__',
    ];
    for (const actionType of names) {
      expect(isKnownGuardAction(actionType)).toBe(false);
      for (const rest of [{}, { targetChangedFields: ['display_name'] }, { targetChangedFields: ['display_name'], amount: 0 }, { targetChangedFields: ['iban'] }]) {
        expect(outcome({ actionType, ...rest }), JSON.stringify([actionType, rest])).toBe(PERSON);
      }
    }
    for (const actionType of Object.values(GUARD_ACTION_TYPES)) expect(isKnownGuardAction(actionType)).toBe(true);
    // It never relaxes a refusal, and observing blocks nothing.
    expect(evaluateGuardPolicy({ actionType: 'x', riskFlags: ['impossible_travel'] }).decision).toBe(GUARD_DECISIONS.DENY);
    const observed = applyEnforcementMode(evaluateGuardPolicy({ actionType: 'x' }), ENFORCEMENT_MODES.OBSERVE);
    expect(observed).toMatchObject({ decision: GUARD_DECISIONS.OBSERVE, observed_decision: GUARD_DECISIONS.ALLOW_WITH_SIGNOFF });
    expect(buildInitiatorAttestation(evaluateGuardPolicy({ actionType: 'x' }), { actionType: 'x', policyId: 'p' })).toMatchObject({ escalation_trigger: 'policy_rule' });
  });

  it('lets a benefit address change pass only when every named field is cosmetic', () => {
    const actionType = GUARD_ACTION_TYPES.BENEFIT_ADDRESS_CHANGE;
    expect(evaluateGuardPolicy({ actionType, targetChangedFields: ['display_name'] }).decision).toBe(GUARD_DECISIONS.ALLOW);
    for (const targetChangedFields of [
      ['display_name', 'mailing_address'],
      ['display_name', 'street_line_1'],
      ['display_name', ''],
      ['Display_Name'],
    ]) {
      expect(outcome({ actionType, targetChangedFields }), JSON.stringify(targetChangedFields)).toBe(PERSON);
    }
  });

  it('counts a change the request shows but does not list', () => {
    const actionType = GUARD_ACTION_TYPES.BENEFIT_ADDRESS_CHANGE;
    expect(outcome({
      actionType, targetChangedFields: ['display_name'], undeclaredChangedFields: ['mailing_address'],
    })).toBe(PERSON);
    // It adds to the list, it never stands in for a missing one.
    expect(outcome({
      actionType, targetChangedFields: [], undeclaredChangedFields: ['display_name'],
    })).toBe(PERSON);
  });

  it.each([
    [GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE],
    [GUARD_ACTION_TYPES.GOV_DISBURSEMENT_RELEASE],
    [GUARD_ACTION_TYPES.GOV_GRANT_DISBURSEMENT],
  ])('%s keeps its value tier when the request names a money-destination field', (actionType) => {
    for (const amount of [100, 50_000, 999_999, 1_000_000, 5_000_000]) {
      const plain = evaluateGuardPolicy({ actionType, amount, targetChangedFields: [] });
      const named = evaluateGuardPolicy({ actionType, amount, targetChangedFields: ['bank_account'] });
      expect(named.signoffTier, `amount ${amount}`).toBe(plain.signoffTier);
    }
    const large = evaluateGuardPolicy({ actionType, amount: 1_000_000, targetChangedFields: ['payment_destination_hash'] });
    expect(large.signoffTier).toBe('dual');
    expect(large.reasons.join(' ')).toMatch(/dual authorization/);
  });

  it('puts the lists that decide these cases into the hashed policy content', () => {
    expect(GUARD_POLICY_CONTENT.policy_engine).toBe('EP-GUARD-POLICY-v3');
    expect(GUARD_POLICY_CONTENT.mint_critical_floor_actions).toContain(GUARD_ACTION_TYPES.VENDOR_BANK_ACCOUNT_CHANGE);
    expect(GUARD_POLICY_CONTENT.benefit_cosmetic_fields).toEqual(['display_name']);
    expect(GUARD_POLICY_CONTENT.known_actions).toEqual(Object.values(GUARD_ACTION_TYPES));
    expect(GUARD_POLICY_CONTENT.unknown_action_decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
  });
});

// ─── applyEnforcementMode ─────────────────────────────────────────────────

describe('applyEnforcementMode: observe mode', () => {
  it('downgrades DENY to OBSERVE in observe mode', () => {
    const base = { decision: GUARD_DECISIONS.DENY, reasons: ['x'], signoffRequired: false };
    const r = applyEnforcementMode(base, ENFORCEMENT_MODES.OBSERVE);
    expect(r.decision).toBe(GUARD_DECISIONS.OBSERVE);
    expect(r.observed_decision).toBe(GUARD_DECISIONS.DENY);
  });

  it('downgrades ALLOW_WITH_SIGNOFF to OBSERVE in observe mode', () => {
    const base = { decision: GUARD_DECISIONS.ALLOW_WITH_SIGNOFF, reasons: ['x'], signoffRequired: true };
    const r = applyEnforcementMode(base, ENFORCEMENT_MODES.OBSERVE);
    expect(r.decision).toBe(GUARD_DECISIONS.OBSERVE);
    expect(r.observed_decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
  });

  it('passes ALLOW unchanged in observe mode', () => {
    const base = { decision: GUARD_DECISIONS.ALLOW, reasons: ['x'], signoffRequired: false };
    const r = applyEnforcementMode(base, ENFORCEMENT_MODES.OBSERVE);
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW);
  });
});

describe('applyEnforcementMode: warn + enforce', () => {
  it('passes decisions through unchanged in warn mode', () => {
    const base = { decision: GUARD_DECISIONS.DENY, reasons: ['x'], signoffRequired: false };
    expect(applyEnforcementMode(base, ENFORCEMENT_MODES.WARN)).toEqual(base);
  });

  it('passes decisions through unchanged in enforce mode', () => {
    const base = { decision: GUARD_DECISIONS.ALLOW_WITH_SIGNOFF, reasons: ['x'], signoffRequired: true };
    expect(applyEnforcementMode(base, ENFORCEMENT_MODES.ENFORCE)).toEqual(base);
  });
});

// ─── hashCanonicalAction ──────────────────────────────────────────────────

describe('hashCanonicalAction', () => {
  it('produces a 64-char hex string (sha256)', () => {
    const h = hashCanonicalAction({ a: 1 });
    expect(h).toMatch(/^[0-9a-f]{64}$/);
  });

  it('is deterministic — same input gives same hash', () => {
    const a = { foo: 'bar', n: 1 };
    expect(hashCanonicalAction(a)).toBe(hashCanonicalAction(a));
  });

  it('is order-insensitive — keys reordered produce same hash', () => {
    const h1 = hashCanonicalAction({ a: 1, b: 2, c: 3 });
    const h2 = hashCanonicalAction({ c: 3, a: 1, b: 2 });
    expect(h1).toBe(h2);
  });

  it('detects tampering — changing a field changes the hash', () => {
    const h1 = hashCanonicalAction({ amount: 100 });
    const h2 = hashCanonicalAction({ amount: 101 });
    expect(h1).not.toBe(h2);
  });

  it('handles nested objects with sorted keys', () => {
    const h1 = hashCanonicalAction({ outer: { a: 1, b: 2 } });
    const h2 = hashCanonicalAction({ outer: { b: 2, a: 1 } });
    expect(h1).toBe(h2);
  });

  it('handles arrays preserving order', () => {
    const h1 = hashCanonicalAction({ list: [1, 2, 3] });
    const h2 = hashCanonicalAction({ list: [3, 2, 1] });
    expect(h1).not.toBe(h2);
  });

  it('accepts null but refuses values that could disappear from the action hash', () => {
    expect(() => hashCanonicalAction({ a: null })).not.toThrow();
    expect(() => hashCanonicalAction({ a: undefined })).toThrow(/canonicalization profile/);
    expect(() => hashCanonicalAction({ a: new Date('2026-08-01T00:00:00Z') })).toThrow(/canonicalization profile/);
    expect(() => hashCanonicalAction({ a: new Map([['amount', 100]]) })).toThrow(/canonicalization profile/);

    const sparse = [] as unknown[];
    sparse[1] = 'effect';
    expect(() => hashCanonicalAction({ sparse })).toThrow(/canonicalization profile/);

    const symbol = Symbol('unbound');
    const hidden = { amount: 100, [symbol]: 'different authority' };
    expect(() => hashCanonicalAction(hidden)).toThrow(/canonicalization profile/);
  });

  it('refuses accessor-backed action material without invoking the accessor', () => {
    let reads = 0;
    const action = Object.defineProperty({}, 'amount', {
      enumerable: true,
      get() {
        reads += 1;
        return 100;
      },
    });
    expect(() => hashCanonicalAction(action)).toThrow(/canonicalization profile/);
    expect(reads).toBe(0);
  });
});

// ─── buildInitiatorAttestation (PIP-007) ──────────────────────────────────

describe('buildInitiatorAttestation: trigger mapping (PIP-007 §1 + deployment table)', () => {
  const POLICY = 'ep:policy:fin@v1';

  it('returns undefined for a non-escalating decision (ALLOW)', () => {
    const dec = { decision: GUARD_DECISIONS.ALLOW, signoffRequired: false, reasons: ['Policy satisfied.'] };
    expect(buildInitiatorAttestation(dec, { actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE, policyId: POLICY })).toBeUndefined();
  });

  it('returns undefined for a DENY decision (no context, no attestation)', () => {
    const dec = { decision: GUARD_DECISIONS.DENY, signoffRequired: false, reasons: ['Impossible travel detected.'] };
    expect(buildInitiatorAttestation(dec, { actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE, policyId: POLICY })).toBeUndefined();
  });

  it('maps a money-destination field change → policy_rule + destination rule id', () => {
    const dec = evaluateGuardPolicy({
      organizationId: 'o', actorId: 'u', actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.VENDOR_BANK_ACCOUNT_CHANGE,
      targetChangedFields: ['bank_account'], riskFlags: [], authStrength: 'mfa',
    });
    const att = buildInitiatorAttestation(dec, {
      actionType: GUARD_ACTION_TYPES.VENDOR_BANK_ACCOUNT_CHANGE, policyId: POLICY, targetChangedFields: ['bank_account'],
    });
    expect(att.escalation_trigger).toBe('policy_rule');
    expect(att.policy_basis).toBe(`${POLICY}/rule:money-destination-change`);
    expect(att.statement).toMatch(/Money destination change/);
  });

  it('maps a LARGE_PAYMENT_RELEASE single tier → magnitude + threshold rule id', () => {
    const dec = evaluateGuardPolicy({
      organizationId: 'o', actorId: 'u', actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
      targetChangedFields: [], amount: 250_000, riskFlags: [], authStrength: 'mfa',
    });
    const att = buildInitiatorAttestation(dec, { actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE, policyId: POLICY });
    expect(att.escalation_trigger).toBe('magnitude');
    expect(att.policy_basis).toBe(`${POLICY}/rule:payment-threshold-single`);
  });

  it('maps a LARGE_PAYMENT_RELEASE dual tier → magnitude + dual threshold rule id', () => {
    const dec = evaluateGuardPolicy({
      organizationId: 'o', actorId: 'u', actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
      targetChangedFields: [], amount: 1_400_000, riskFlags: [], authStrength: 'mfa',
    });
    const att = buildInitiatorAttestation(dec, { actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE, policyId: POLICY });
    expect(att.escalation_trigger).toBe('magnitude');
    expect(att.policy_basis).toBe(`${POLICY}/rule:payment-threshold-dual`);
  });

  it('maps an AI_AGENT_PAYMENT_ACTION gate → authority_gap + agent-action rule id', () => {
    const dec = evaluateGuardPolicy({
      organizationId: 'o', actorId: 'agent', actorRole: 'agent',
      actionType: GUARD_ACTION_TYPES.AI_AGENT_PAYMENT_ACTION,
      targetChangedFields: [], amount: 100, riskFlags: [], authStrength: 'service_account',
    });
    const att = buildInitiatorAttestation(dec, { actionType: GUARD_ACTION_TYPES.AI_AGENT_PAYMENT_ACTION, policyId: POLICY });
    expect(att.escalation_trigger).toBe('authority_gap');
    expect(att.policy_basis).toBe(`${POLICY}/rule:ai-agent-action`);
  });

  it('maps an AML structuring escalation → uncertainty + AML rule id', () => {
    const dec = evaluateGuardPolicy({
      organizationId: 'o', actorId: 'u', actorRole: 'ap',
      actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
      targetChangedFields: [], amount: 2000, riskFlags: [], authStrength: 'mfa',
      aml: { counterpartyName: 'Smurf Co', amount: 9500, recentAmounts: [9400, 9600] },
    });
    const att = buildInitiatorAttestation(dec, { actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE, policyId: POLICY });
    expect(att.escalation_trigger).toBe('uncertainty');
    expect(att.policy_basis).toBe(`${POLICY}/rule:aml-screening`);
  });

  it('maps a caseworker_override → policy_rule + override rule id', () => {
    const dec = evaluateGuardPolicy({
      organizationId: 'o', actorId: 'u', actorRole: 'caseworker',
      actionType: GUARD_ACTION_TYPES.CASEWORKER_OVERRIDE,
      targetChangedFields: [], riskFlags: [], authStrength: 'mfa',
    });
    const att = buildInitiatorAttestation(dec, { actionType: GUARD_ACTION_TYPES.CASEWORKER_OVERRIDE, policyId: POLICY });
    expect(att.escalation_trigger).toBe('policy_rule');
    expect(att.policy_basis).toBe(`${POLICY}/rule:caseworker-override`);
  });

  it('maps GovGuard eligibility/provider rules to policy_rule bases', () => {
    const dec = evaluateGuardPolicy({
      organizationId: 'o', actorId: 'u', actorRole: 'caseworker',
      actionType: GUARD_ACTION_TYPES.GOV_ELIGIBILITY_OVERRIDE,
      targetChangedFields: ['eligibility_status'], riskFlags: [], authStrength: 'mfa',
    });
    const att = buildInitiatorAttestation(dec, { actionType: GUARD_ACTION_TYPES.GOV_ELIGIBILITY_OVERRIDE, policyId: POLICY });
    expect(att.escalation_trigger).toBe('policy_rule');
    expect(att.policy_basis).toBe(`${POLICY}/rule:gov-eligibility-override`);
  });

  it('falls back to policy_rule for any other signoff-required escalation', () => {
    // A hand-built signoff decision that matches no actionType branch.
    const dec = { decision: GUARD_DECISIONS.ALLOW_WITH_SIGNOFF, signoffRequired: true, reasons: ['Some rule fired.'] };
    const att = buildInitiatorAttestation(dec, { actionType: 'some_other_type', policyId: POLICY, targetChangedFields: [] });
    expect(att.escalation_trigger).toBe('policy_rule');
    expect(att.policy_basis).toBe(`${POLICY}/rule:signoff-required`);
  });

  it('uses a default policy id when none is supplied', () => {
    const dec = { decision: GUARD_DECISIONS.ALLOW_WITH_SIGNOFF, signoffRequired: true, reasons: ['x'] };
    const att = buildInitiatorAttestation(dec, { actionType: 'x', targetChangedFields: [] });
    expect(att.policy_basis).toBe('ep:policy:guard/rule:signoff-required');
  });

  it('caps the statement at 280 characters (PIP-007 §1)', () => {
    const long = 'word '.repeat(100); // ~500 chars
    const dec = { decision: GUARD_DECISIONS.ALLOW_WITH_SIGNOFF, signoffRequired: true, reasons: [long] };
    const att = buildInitiatorAttestation(dec, { actionType: 'x', policyId: POLICY, targetChangedFields: [] });
    expect(att.statement.length).toBeLessThanOrEqual(ATTESTATION_STATEMENT_MAX);
    expect(att.statement.endsWith('…')).toBe(true);
  });

  it('returns undefined when the decision object is missing', () => {
    expect(buildInitiatorAttestation(undefined, { actionType: 'x' })).toBeUndefined();
  });
});

describe('Class A by default — requiredAssurance on high-risk signoff decisions', () => {
  it('stamps requiredAssurance:A on a money-destination change', () => {
    const d = evaluateGuardPolicy({ actionType: 'vendor_bank_account_change', targetChangedFields: ['bank_account'] });
    expect(d.signoffRequired).toBe(true);
    expect(d.requiredAssurance).toBe('A');
  });

  it('stamps requiredAssurance:A on a large payment release', () => {
    const d = evaluateGuardPolicy({ actionType: 'large_payment_release', amount: 60_000, targetChangedFields: [] });
    expect(d.requiredAssurance).toBe('A');
  });

  it('stamps requiredAssurance:A on AI-agent payment and caseworker override', () => {
    expect(evaluateGuardPolicy({ actionType: 'ai_agent_payment_action', targetChangedFields: [] }).requiredAssurance).toBe('A');
    expect(evaluateGuardPolicy({ actionType: 'caseworker_override', targetChangedFields: [] }).requiredAssurance).toBe('A');
  });

  it('does NOT require Class A for a low-risk, default-allow action', () => {
    const d = evaluateGuardPolicy({ actionType: 'benefit_address_change', targetChangedFields: ['display_name'] });
    expect(d.signoffRequired).toBe(false);
    expect(d.requiredAssurance).toBeUndefined();
  });

  it('stamps requiredAssurance:A on GovGuard-specific high-risk actions', () => {
    for (const actionType of [
      'gov.vendor_payment_destination_change',
      'gov.disbursement_release',
      'gov.grant_disbursement',
      'gov.provider_enrollment_change',
      'gov.eligibility_override',
    ]) {
      const d = evaluateGuardPolicy({ actionType, targetChangedFields: [], amount: 1 });
      expect(d.signoffRequired).toBe(true);
      expect(d.requiredAssurance).toBe('A');
    }
  });
});

describe('#4 policy-content hash — receipt binds rule content, not just id+version', () => {
  it('guardPolicyContentHash is a deterministic hex digest', () => {
    expect(guardPolicyContentHash()).toMatch(/^[0-9a-f]{64}$/);
    expect(guardPolicyContentHash()).toBe(guardPolicyContentHash());
  });

  it('computeGuardPolicyHash binds the content hash, not just {policy_id, version}', () => {
    const stub = hashCanonicalAction({ policy_id: 'p1', version: 1 });
    expect(computeGuardPolicyHash('p1')).not.toBe(stub); // no longer the weak label-only hash
    expect(computeGuardPolicyHash('p1')).not.toBe(computeGuardPolicyHash('p2')); // still distinguishes which policy
  });
});

// ─── Economic defense (Doc-2): value-tiered escalation is SCORE-INDEPENDENT ──
// The whole point of value-based escalation is that a farmed/maxed trust score
// CANNOT buy down the human-authorization requirement for a high-value action.
// These lock that property: the guard tier depends only on amount/risk, never on
// any trust/score/establishment context an attacker could farm.
describe('evaluateGuardPolicy: value tier cannot be bought down by trust score', () => {
  const base = {
    organizationId: 'org_1',
    actorId: 'user_1',
    actorRole: 'ap',
    actionType: GUARD_ACTION_TYPES.LARGE_PAYMENT_RELEASE,
    targetChangedFields: [],
    riskFlags: [],
    authStrength: 'phishing_resistant_mfa',
  };

  it('>= $1M always requires dual authorization', () => {
    const r = evaluateGuardPolicy({ ...base, amount: 1_000_000 });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.signoffTier).toBe('dual');
  });

  it('>= $50k requires single signoff', () => {
    const r = evaluateGuardPolicy({ ...base, amount: 50_000 });
    expect(r.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
    expect(r.signoffTier).toBe('single');
  });

  it('injecting a maxed trust score / establishment does NOT downgrade the dual tier', () => {
    // Attacker-controlled "trust" fields must be inert to the value tier.
    const farmed = evaluateGuardPolicy({
      ...base,
      amount: 1_000_000,
      // none of these are inputs to the guard tier — prove they're ignored:
      trustScore: 100,
      score: 100,
      established: true,
      emilia_score: 100,
      submitter_established: true,
    });
    expect(farmed.signoffTier).toBe('dual');
    expect(farmed.decision).toBe(GUARD_DECISIONS.ALLOW_WITH_SIGNOFF);
  });
});
