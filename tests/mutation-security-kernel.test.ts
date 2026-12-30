// SPDX-License-Identifier: Apache-2.0
import crypto from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import {
  MemoryConsumptionStore,
  createDurableConsumptionStore,
  createMemoryBackend,
  isSecureConsumptionStore,
} from '../packages/gate/store.js';
import { canonicalize, createGate, hashCanonical } from '../packages/gate/index.js';
import { createDefaultActionControlManifest } from '../packages/gate/action-control-manifest.js';
import {
  fieldOriginProfileDigest,
  signFieldOriginEvidence,
} from '../packages/gate/field-origin-evidence.js';
import { signBoundedExecutionProgram } from '../packages/gate/bounded-execution-program.js';
import {
  __relianceSecurityInternals,
  evaluateReliance,
  RELIANCE_PROFILE_VERSION,
  validateRelianceProfile,
} from '../packages/verify/reliance.js';
import {
  __authoritySecurityInternals,
  authorityBinding,
  authorityResultCore,
  evaluateAuthorityVerdict,
  normalizeAuthorityRecord,
} from '../lib/authority/resolver.js';

function token(prefix = 'owner') {
  let n = 0;
  return () => `${prefix}-${String(++n).padStart(24, '0')}`;
}

const FIXTURE_VENDOR_ID = 'V-88012';

function mintSoftwareReceipt(actionType, createdAt = new Date().toISOString()) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const payload = {
    receipt_id: `mutation_${crypto.randomUUID()}`,
    subject: 'agent:mutation-test',
    issuer: 'ep:org:mutation-test',
    created_at: createdAt,
    // The guarded fixture action pins `vendor_id` as its material field: a
    // guarded manifest entry that pins none binds a receipt to the action TYPE
    // alone, and validateActionRiskManifest now refuses it at author time.
    claim: { action_type: actionType, outcome: 'allow', vendor_id: FIXTURE_VENDOR_ID },
  };
  const value = crypto.sign(null, Buffer.from(canonicalize(payload), 'utf8'), privateKey).toString('base64url');
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
    receipt: {
      '@version': 'EP-RECEIPT-v1',
      payload,
      signature: { algorithm: 'Ed25519', value },
    },
  };
}

const FIELD_ORIGIN_NOW = '2026-08-15T22:30:00.000Z';
const FIELD_ORIGIN_NOW_MS = Date.parse(FIELD_ORIGIN_NOW);
const FIELD_ORIGIN_ACTION = {
  action_type: 'payment.release',
  vendor_id: 'V-88012',
  memo: 'Untrusted invoice note, bounded as data',
};
const FIELD_ORIGIN_PROFILE = {
  profile_id: 'profile:mutation-field-origin:01',
  relying_party_id: 'rp:mutation-field-origin',
  action_type: FIELD_ORIGIN_ACTION.action_type,
  fields: [
    {
      path: '/action_type',
      role: 'control',
      required: true,
      allowed_origins: ['operator_pinned'],
      snapshot_policy: 'immutable',
      max_snapshot_age_sec: null,
      allowed_transform_ids: [],
    },
    {
      path: '/vendor_id',
      role: 'control',
      required: true,
      allowed_origins: ['operator_pinned', 'approver_supplied'],
      snapshot_policy: 'immutable',
      max_snapshot_age_sec: null,
      allowed_transform_ids: [],
    },
    {
      path: '/memo',
      role: 'bounded_data',
      required: false,
      allowed_origins: ['operator_pinned', 'approver_supplied', 'untrusted_bounded'],
      snapshot_policy: 'either',
      max_snapshot_age_sec: 300,
      allowed_transform_ids: [],
    },
  ],
  transforms: [],
};

function fieldOriginMutationHarness() {
  const evidenceKeys = crypto.generateKeyPairSync('ed25519');
  const evidenceKeyId = 'key:mutation-field-origin';
  const signer = {
    issuer_id: FIELD_ORIGIN_PROFILE.relying_party_id,
    key_id: evidenceKeyId,
    private_key: evidenceKeys.privateKey,
  };
  const trustedKeys = {
    [evidenceKeyId]: {
      issuer_id: FIELD_ORIGIN_PROFILE.relying_party_id,
      public_key: evidenceKeys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
    },
  };
  const programKeys = crypto.generateKeyPairSync('ed25519');
  const programKeyId = 'key:mutation-field-origin-program';
  const programIssuer = 'customer:mutation-finance';
  const profileDigest = fieldOriginProfileDigest(FIELD_ORIGIN_PROFILE);
  const artifact = signBoundedExecutionProgram({
    program_id: 'program:mutation-field-origin:01',
    tenant_id: 'tenant:mutation-design-partner',
    version: 1,
    subject_id: 'agent:mutation-finance:01',
    audience: 'gate:mutation-finance:01',
    objective_digest: `sha256:${'1'.repeat(64)}`,
    authorization_digest: `sha256:${'2'.repeat(64)}`,
    presentation_digest: `sha256:${'3'.repeat(64)}`,
    supersedes_program_digest: null,
    issued_at: '2026-08-15T22:00:00.000Z',
    valid_from: '2026-08-15T22:10:00.000Z',
    expires_at: '2026-08-15T23:30:00.000Z',
    max_total_occurrences: 1,
    max_concurrent_effects: 1,
    budgets: [{ budget_id: 'payment-release-attempts', unit: 'attempt', limit: 1 }],
    nodes: [{
      node_id: 'payment-release',
      action: {
        mode: 'profile',
        profile_id: FIELD_ORIGIN_PROFILE.profile_id,
        profile_digest: profileDigest,
      },
      trust_program_digest: `sha256:${'4'.repeat(64)}`,
      depends_on: [],
      max_occurrences: 1,
      charges: [{ budget_id: 'payment-release-attempts', amount: 1 }],
    }],
  }, {
    issuer_id: programIssuer,
    key_id: programKeyId,
    private_key: programKeys.privateKey,
  });
  const executionProgram = {
    artifact,
    verification_options: {
      trusted_keys: {
        [programKeyId]: {
          issuer_id: programIssuer,
          public_key: programKeys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
        },
      },
      now: FIELD_ORIGIN_NOW,
      expected_program_id: 'program:mutation-field-origin:01',
      expected_tenant_id: 'tenant:mutation-design-partner',
      expected_authorizer_id: programIssuer,
      expected_authorization_digest: `sha256:${'2'.repeat(64)}`,
      expected_audience: 'gate:mutation-finance:01',
    },
    node_id: 'payment-release',
  };
  return { signer, trustedKeys, executionProgram };
}

function fieldOriginAnnotations(overrides = {}) {
  return Object.keys(FIELD_ORIGIN_ACTION).sort().map((key) => ({
    path: `/${key}`,
    origin_class: key === 'memo' ? 'untrusted_bounded' : 'operator_pinned',
    snapshot: { kind: 'immutable', observed_at: null, source_version: null },
    transform: null,
    ...(overrides[`/${key}`] ?? {}),
  }));
}

describe('mutation oracles for the replay kernel', () => {
  it('memory store separates reserved and committed state', async () => {
    const store = new MemoryConsumptionStore();
    expect(await store.reserve('a')).toBe(true);
    expect(await store.reserve('a')).toBe(false);
    expect(await store.consume('a')).toBe(false);
    expect(await store.commit('a')).toBe(true);
    expect(await store.has('a')).toBe(true);
    expect(store.size).toBe(1);
    expect(await store.reserve('b')).toBe(true);
    expect(await store.release('b')).toBe(true);
    expect(await store.has('b')).toBe(false);
  });

  it('durable store requires every atomic primitive and a token source', () => {
    expect(() => createDurableConsumptionStore({})).toThrow(/addIfAbsent/);
    expect(() => createDurableConsumptionStore({ addIfAbsent() {} })).toThrow(/compareAndSet/);
    expect(() => createDurableConsumptionStore({ addIfAbsent() {}, compareAndSet() {} })).toThrow(/deleteIfValue/);
    expect(() => createDurableConsumptionStore({ addIfAbsent() {}, compareAndSet() {}, deleteIfValue() {} })).toThrow(/has/);
    expect(() => createDurableConsumptionStore(createMemoryBackend(), { reservationTokenFactory: 'not-a-function' })).toThrow(/must be a function/);
  });

  it('rejects a non-positive, non-integer, or unsafe ttlSeconds and accepts a positive one', () => {
    const good = { reservationTokenFactory: () => '1234567890abcdef' };
    expect(() => createDurableConsumptionStore(createMemoryBackend(), { ttlSeconds: 0, ...good }))
      .toThrow(/positive safe integer/);
    expect(() => createDurableConsumptionStore(createMemoryBackend(), { ttlSeconds: -1, ...good }))
      .toThrow(/positive safe integer/);
    expect(() => createDurableConsumptionStore(createMemoryBackend(), { ttlSeconds: 1.5, ...good }))
      .toThrow(/positive safe integer/);
    expect(() => createDurableConsumptionStore(createMemoryBackend(), { ttlSeconds: Number.MAX_SAFE_INTEGER + 1, ...good }))
      .toThrow(/positive safe integer/);
    // A ttl of exactly 1 is the smallest legal value and MUST NOT throw.
    expect(() => createDurableConsumptionStore(createMemoryBackend(), { ttlSeconds: 1, ...good })).not.toThrow();
    // undefined/null are allowed (no ttl); they take the permanent-consumption path.
    expect(() => createDurableConsumptionStore(createMemoryBackend(), { ttlSeconds: null, ...good })).not.toThrow();
  });

  it('surfaces exact capability flags: durability tracks the backend, ttl sets retention and permanence', () => {
    const good = { reservationTokenFactory: () => '1234567890abcdef' };
    const durableBackend = { ...createMemoryBackend(), durable: true };

    const noTtl = createDurableConsumptionStore(createMemoryBackend(), good);
    expect(noTtl.durable).toBe(false);            // memory backend is not durable
    expect(noTtl.ownershipFenced).toBe(true);
    expect(noTtl.permanentConsumption).toBe(true); // no ttl => permanent
    expect(noTtl.retentionSeconds).toBe(null);

    const withTtl = createDurableConsumptionStore(durableBackend, { ttlSeconds: 30, ...good });
    expect(withTtl.durable).toBe(true);            // backend.durable === true propagates
    expect(withTtl.permanentConsumption).toBe(false); // a ttl means consumption is not permanent
    expect(withTtl.retentionSeconds).toBe(30);

    // durability is strict-equality on the backend flag, never coerced from a truthy value.
    const truthyDurable = { ...createMemoryBackend(), durable: 1 };
    expect(createDurableConsumptionStore(truthyDurable, good).durable).toBe(false);

    const explicitNull = createDurableConsumptionStore(durableBackend, { ttlSeconds: null, ...good });
    expect(explicitNull.permanentConsumption).toBe(true);
    expect(explicitNull.retentionSeconds).toBe(null);
  });

  it('exposes backend readiness without inventing a healthy fallback', async () => {
    const noHealth = createDurableConsumptionStore(createMemoryBackend(), {
      reservationTokenFactory: () => '1234567890abcdef',
    });
    await expect(noHealth.health()).resolves.toEqual({
      ok: false,
      reason: 'backend_health_unavailable',
    });

    const backend = createMemoryBackend();
    const verdict = { ok: true, version: 'test-backend-v1' };
    backend.health = vi.fn(async () => verdict);
    const ready = createDurableConsumptionStore(backend, {
      reservationTokenFactory: () => '1234567890abcdef',
    });
    await expect(ready.health()).resolves.toBe(verdict);
    expect(backend.health).toHaveBeenCalledTimes(1);
  });

  it('requires the complete secure-store capability shape', () => {
    expect(isSecureConsumptionStore(null)).toBe(false);
    expect(isSecureConsumptionStore('store')).toBe(false);
    const complete = {
      durable: true,
      ownershipFenced: true,
      permanentConsumption: true,
      async consume() {},
      async reserve() {},
      async commit() {},
    };
    expect(isSecureConsumptionStore(complete)).toBe(true);
    for (const missing of ['durable', 'ownershipFenced', 'permanentConsumption', 'consume', 'reserve', 'commit']) {
      expect(isSecureConsumptionStore({ ...complete, [missing]: undefined })).toBe(false);
    }
  });

  it('the in-memory backend declares itself non-durable', () => {
    expect(createMemoryBackend().durable).toBe(false);
  });

  it('commits only its exact opaque reservation and then refuses replay', async () => {
    const backend = createMemoryBackend();
    const store = createDurableConsumptionStore(backend, {
      ttlSeconds: 60,
      reservationTokenFactory: token(),
    });
    expect(await store.reserve('a')).toBe(true);
    expect(await backend.get('a')).toMatch(/^reserved:v2:/);
    expect(await store.commit('a')).toBe(true);
    expect(await backend.get('a')).toBe('committed:v2');
    expect(await store.reserve('a')).toBe(false);
    expect(await store.consume('a')).toBe(false);
  });

  it('a non-owner cannot commit or release an existing reservation', async () => {
    const backend = createMemoryBackend();
    const owner = createDurableConsumptionStore(backend, { reservationTokenFactory: token('owner') });
    const stranger = createDurableConsumptionStore(backend, { reservationTokenFactory: token('stranger') });
    expect(await owner.reserve('a')).toBe(true);
    await expect(stranger.commit('a')).rejects.toThrow(/does not own/);
    await expect(stranger.release('a')).rejects.toThrow(/does not own/);
    expect(await backend.has('a')).toBe(true);
  });

  it('refuses weak reservation tokens before touching shared state', async () => {
    const backend = createMemoryBackend();
    const store = createDurableConsumptionStore(backend, { reservationTokenFactory: () => 'short' });
    await expect(store.reserve('a')).rejects.toThrow(/at least 16/);
    expect(await backend.has('a')).toBe(false);
  });

  it('enforces the exact 16-character token boundary and strict backend booleans', async () => {
    const backend = createMemoryBackend();
    const exact = createDurableConsumptionStore(backend, { reservationTokenFactory: () => '1234567890abcdef' });
    expect(await exact.reserve('exact')).toBe(true);

    const short = createDurableConsumptionStore(backend, { reservationTokenFactory: () => '1234567890abcde' });
    await expect(short.reserve('short')).rejects.toThrow(/at least 16/);
    const nonString = createDurableConsumptionStore(backend, { reservationTokenFactory: () => null });
    await expect(nonString.reserve('null')).rejects.toThrow(/unpredictable string/);

    const truthyBackend = {
      async addIfAbsent() { return 1; },
      async compareAndSet() { return 1; },
      async deleteIfValue() { return 1; },
      async has() { return 1; },
    };
    const strict = createDurableConsumptionStore(truthyBackend, { reservationTokenFactory: () => '1234567890abcdef' });
    expect(await strict.reserve('truthy')).toBe(false);
    expect(await strict.consume('truthy')).toBe(false);
    expect(await strict.has('truthy')).toBe(false);
  });

  it('passes TTL only to committed states and rejects missing secure randomness', async () => {
    const calls = [];
    const backend = {
      async addIfAbsent(_key, _value, options) { calls.push(options); return true; },
      async compareAndSet(_key, _expected, _replacement, options) { calls.push(options); return true; },
      async deleteIfValue() { return true; },
      async has() { return false; },
    };
    const store = createDurableConsumptionStore(backend, { ttlSeconds: 30, reservationTokenFactory: () => '1234567890abcdef' });
    expect(await store.reserve('a')).toBe(true);
    expect(await store.commit('a')).toBe(true);
    expect(await store.consume('b')).toBe(true);
    expect(calls).toEqual([undefined, { ttlSeconds: 30 }, { ttlSeconds: 30 }]);

    const original = globalThis.crypto;
    vi.stubGlobal('crypto', {});
    try {
      const noRandom = createDurableConsumptionStore(createMemoryBackend());
      await expect(noRandom.reserve('no-random')).rejects.toThrowError(
        'secure crypto.randomUUID() is required for durable reservation fencing',
      );
    } finally {
      vi.stubGlobal('crypto', original);
    }
  });

  it('rejects an absent backend through the durable contract instead of a native throw', () => {
    expect(() => createDurableConsumptionStore()).toThrowError(
      /backend must implement async addIfAbsent\(\)/,
    );
  });

  it('does not record ownership when the atomic reservation loses', async () => {
    const backend = {
      async addIfAbsent() { return false; },
      async compareAndSet() { return true; },
      async deleteIfValue() { return true; },
      async has() { return false; },
    };
    const store = createDurableConsumptionStore(backend, {
      reservationTokenFactory: () => '1234567890abcdef',
    });
    expect(await store.reserve('lost')).toBe(false);
    await expect(store.commit('lost')).rejects.toThrow(/does not own reservation lost/);
    await expect(store.release('lost')).rejects.toThrow(/does not own reservation lost/);
  });

  it('uses a secure default owner token and exposes exact shared state', async () => {
    const backend = createMemoryBackend();
    const store = createDurableConsumptionStore(backend);
    expect(await store.reserve('a')).toBe(true);
    expect(await backend.get('a')).toMatch(/^reserved:v2:[0-9a-f-]{36}$/);
    expect(await store.has('a')).toBe(true);
    expect(await store.release('a')).toBe(true);
    expect(await store.has('a')).toBe(false);
    expect(await store.consume('b')).toBe(true);
    expect(await store.has('b')).toBe(true);
  });

  it('fails closed when reservation ownership changes after local acquisition', async () => {
    const backend = createMemoryBackend();
    const store = createDurableConsumptionStore(backend, { reservationTokenFactory: token() });
    expect(await store.reserve('commit')).toBe(true);
    const commitValue = await backend.get('commit');
    expect(await backend.deleteIfValue('commit', commitValue)).toBe(true);
    expect(await backend.addIfAbsent('commit', 'reserved:v2:replacement-owner-token')).toBe(true);
    await expect(store.commit('commit')).rejects.toThrow(/ownership was lost/);
    expect(await backend.get('commit')).toBe('reserved:v2:replacement-owner-token');

    expect(await store.reserve('release')).toBe(true);
    const releaseValue = await backend.get('release');
    expect(await backend.deleteIfValue('release', releaseValue)).toBe(true);
    expect(await backend.addIfAbsent('release', 'reserved:v2:replacement-owner-token')).toBe(true);
    await expect(store.release('release')).rejects.toThrow(/ownership was lost/);
    expect(await backend.get('release')).toBe('reserved:v2:replacement-owner-token');
  });
});

describe('mutation oracles for Gate admission inputs', () => {
  const manifest = {
    '@version': 'EP-ACTION-RISK-MANIFEST-v0.1',
    actions: [{
      id: 'release',
      action_type: 'payment.release',
      receipt_required: true,
      risk: 'critical',
      assurance_class: 'class_a',
      execution_binding: { required_fields: ['vendor_id'] },
      match: { protocol: 'mcp', tool: 'release_payment' },
    }],
  };

  it('refuses presenter aliases that conflict with the manifest transport identity', async () => {
    const observed = { amount_usd: 25000, beneficiary: 'approved' };
    const gate = createGate({ manifest, allowEphemeralStore: true });
    const result = await gate.check({
      selector: {
        protocol: 'mcp',
        tool: 'release_payment',
        action_type: 'presenter.decoy',
        action: 'presenter.fallback',
        assurance_class: 'software',
      },
      observedAction: observed,
    });

    expect(result).toMatchObject({
      allow: false,
      status: 428,
      reason: 'manifest_selector_conflict',
      action: 'manifest.selector_resolution',
    });
    expect(result.challenge.required).toMatchObject({
      action: 'manifest.selector_resolution',
      assurance_class: 'quorum',
    });
    expect(result.evidence).toMatchObject({
      action: 'manifest.selector_resolution',
      required_tier: 'quorum',
      reason: 'manifest_selector_conflict',
      observed_action_hash: hashCanonical(observed),
    });
    expect(result.evidence.business_authorization).toEqual({
      required: false,
      ok: true,
      reason: null,
      expected: {
        configured: false,
        ok: true,
        reason: null,
        policy_id: null,
        policy_hash: null,
        tenant_id: null,
        allowed_approvers: [],
      },
      evaluated: {
        policy_id: null,
        policy_hash: null,
        tenant_id: null,
        approvers: [],
      },
    });
  });

  it('normalizes Action Control requirements and advertises acquisition only for an observed action', async () => {
    const actionControlManifest = createDefaultActionControlManifest({
      includePassThrough: false,
      service: {
        manifest_url: 'https://controls.example.test/agent-action-control.json',
      },
    });
    const gate = createGate({ manifest: actionControlManifest, allowEphemeralStore: true });
    const selector = { protocol: 'mcp', tool: 'release_payment' };
    const requiredFields = [
      'action_type',
      'amount_usd',
      'currency',
      'payment_instruction_id',
      'beneficiary_account_hash',
    ];
    const caidSelector = { field: 'action_caid' };
    const authorization = {
      authorization_endpoint: 'https://www.emiliaprotocol.ai/api/v1/approvals',
      flow: 'EP-APPROVAL-v1',
    };

    const typeOnly = await gate.check({ selector });
    expect(typeOnly).toMatchObject({
      allow: false,
      status: 428,
      reason: 'receipt_required',
      action: 'payment.release',
      requirement: {
        action_type: 'payment.release',
        execution_binding: { required_fields: requiredFields },
        authorization,
        caid_selector: caidSelector,
      },
    });
    expect(typeOnly.challenge.required).toMatchObject({
      action: 'payment.release',
      action_hash: null,
      manifest: 'https://controls.example.test/agent-action-control.json',
      authorization: null,
      required_fields: requiredFields,
      caid_selector: caidSelector,
    });

    const observedAction = {
      action_type: 'payment.release',
      amount_usd: '25000.00',
      currency: 'USD',
      payment_instruction_id: 'instruction-01',
      beneficiary_account_hash: `sha256:${'a'.repeat(64)}`,
      action_caid: 'caid:payment:instruction-01',
    };
    const observed = await gate.check({
      selector: {
        ...selector,
        manifestUrl: 'https://executor.example.test/pinned-action-controls.json',
      },
      observedAction,
    });
    expect(observed.evidence.observed_action_hash).toBe(hashCanonical(observedAction));
    expect(observed.challenge.required).toMatchObject({
      action_hash: `sha256:${hashCanonical(observedAction)}`,
      manifest: 'https://executor.example.test/pinned-action-controls.json',
      authorization,
      required_fields: requiredFields,
      caid_selector: caidSelector,
    });
  });

  it('fails closed on contradictory Action Control identities with and without transport metadata', async () => {
    const actionControlManifest = createDefaultActionControlManifest({ includePassThrough: false });
    const gate = createGate({ manifest: actionControlManifest, allowEphemeralStore: true });

    const transportConflict = await gate.check({
      selector: {
        protocol: 'mcp',
        tool: 'release_payment',
        action_type: 'deploy.production',
      },
    });
    expect(transportConflict).toMatchObject({
      allow: false,
      status: 428,
      reason: 'manifest_selector_conflict',
      action: 'manifest.selector_resolution',
      requirement: {
        receipt_required: true,
        assurance_class: 'quorum',
        ambiguous_action_ids: ['money_movement.release', 'production.deploy'],
      },
      challenge: {
        required: {
          action: 'manifest.selector_resolution',
          authorization: null,
          required_fields: null,
          caid_selector: null,
        },
      },
    });

    const aliasConflict = await gate.check({
      selector: {
        id: 'money_movement.release',
        action: 'deploy.production',
      },
    });
    expect(aliasConflict).toMatchObject({
      allow: false,
      status: 428,
      reason: 'manifest_selector_conflict',
      action: 'manifest.selector_resolution',
      evidence: {
        ambiguous_action_ids: ['money_movement.release', 'production.deploy'],
      },
    });
  });

  it('uses the documented selector fallbacks only without a pinned manifest requirement', async () => {
    const gate = createGate({ allowEphemeralStore: true });
    const explicit = await gate.check({
      selector: { action_type: 'cloud.delete', action: 'decoy', assurance_class: 'quorum' },
      observedAction: { resource: 'repo:critical' },
    });
    expect(explicit.action).toBe('cloud.delete');
    expect(explicit.challenge.required.assurance_class).toBe('quorum');
    expect(explicit.evidence.observed_action_hash).toBe(hashCanonical({ resource: 'repo:critical' }));

    const fallback = await gate.check({ selector: { action: 'cloud.rotate' } });
    expect(fallback.action).toBe('cloud.rotate');
    expect(fallback.challenge.required.assurance_class).toBe('software');
    expect(fallback.evidence.observed_action_hash).toBe(null);
  });

  it('uses the relying party evidence logger rather than silently creating another log', async () => {
    const record = vi.fn(async (entry) => ({ ...structuredClone(entry), logger: 'pinned' }));
    const gate = createGate({ allowEphemeralStore: true, log: { record } });
    const result = await gate.check({ selector: { action_type: 'cloud.delete' } });
    expect(record).toHaveBeenCalledTimes(1);
    expect(result.evidence.logger).toBe('pinned');
  });

  it('requires the complete capability-store contract and explicit issuer pins', () => {
    const capabilityStore = {
      registerCapability() {},
      reserveSpend() {},
      beginProviderEntry() {},
      recoverPreEntrySpend() {},
      commitSpend() {},
      reconcileSpend() {},
    };
    for (const method of [
      'registerCapability',
      'reserveSpend',
      'beginProviderEntry',
      'recoverPreEntrySpend',
      'commitSpend',
      'reconcileSpend',
    ]) {
      expect(() => createGate({
        capabilityStore: { ...capabilityStore, [method]: undefined },
        capabilityTrustedIssuerKeys: ['issuer-key'],
        allowEphemeralStore: true,
      }), method).toThrow(new RegExp(method));
    }
    for (const capabilityTrustedIssuerKeys of [
      undefined,
      null,
      [],
      [''],
      [1],
      ['issuer-key', ''],
    ]) {
      expect(() => createGate({
        capabilityStore,
        capabilityTrustedIssuerKeys,
        allowEphemeralStore: true,
      })).toThrow(/must explicitly pin at least one capability issuer/);
    }
    expect(() => createGate({
      capabilityStore,
      capabilityTrustedIssuerKeys: ['issuer-key'],
      allowEphemeralStore: true,
    })).not.toThrow();
  });

  it('passes the exact guarded action and receipt identity through the runtime monitor', async () => {
    const { publicKey, receipt } = mintSoftwareReceipt('payment.release');
    const runtimeMonitor = {
      beginCheck: vi.fn(() => 'cycle-1'),
      minimumAssuranceTier: vi.fn((tier) => tier),
      getMode: vi.fn(() => 'normal'),
      preflight: vi.fn(() => ({ ok: true })),
      recordDecision: vi.fn(() => ({ ok: true })),
    };
    const gate = createGate({
      manifest,
      trustedKeys: [publicKey],
      allowEphemeralStore: true,
      runtimeMonitor,
    });
    const result = await gate.check({
      selector: { protocol: 'mcp', tool: 'release_payment' },
      receipt,
    });

    expect(runtimeMonitor.beginCheck).toHaveBeenCalledWith({
      action: 'payment.release',
      receipt_id: receipt.payload.receipt_id,
    });
    expect(runtimeMonitor.minimumAssuranceTier).toHaveBeenCalledWith('class_a');
    expect(runtimeMonitor.recordDecision).toHaveBeenCalledWith(
      'cycle-1',
      expect.objectContaining({
        guarded: true,
        receipt_id: receipt.payload.receipt_id,
      }),
    );
    expect(result._runtime_cycle_id).toBe('cycle-1');
  });

  it('pins manifest quorum policy ahead of per-action and global fallback policies', async () => {
    const actionType = 'payment.release';
    const pinnedPolicy = {
      mode: 'threshold',
      required: 2,
      distinct_humans: true,
      approvers: [
        { role: 'finance', approver: 'ep:approver:alice' },
        { role: 'security', approver: 'ep:approver:bob' },
      ],
    };
    const quorumManifest = structuredClone(manifest);
    quorumManifest.actions[0].assurance_class = 'quorum';
    quorumManifest.actions[0].quorum_policy = pinnedPolicy;
    const { publicKey, receipt } = mintSoftwareReceipt(actionType);
    const gate = createGate({
      manifest: quorumManifest,
      trustedKeys: [publicKey],
      quorumPolicies: { [actionType]: { ...pinnedPolicy, mode: 'invalid-per-action-mode' } },
      quorumPolicy: { ...pinnedPolicy, mode: 'invalid-global-mode' },
      rpId: 'approve.example.test',
      allowedOrigins: ['https://approve.example.test'],
      allowEphemeralStore: true,
    });

    const result = await gate.check({
      selector: { protocol: 'mcp', tool: 'release_payment' },
      receipt,
    });

    expect(result.allow).toBe(false);
    expect(result.reason).toBe('assurance_too_low');
    expect(result.evidence.need_tier).toBe('quorum');
  });

  it('makes field-origin evidence and its customer-pinned profile part of admission', async () => {
    const h = fieldOriginMutationHarness();
    const configuredProfile = structuredClone(FIELD_ORIGIN_PROFILE);
    const configuredTrustedKeys = structuredClone(h.trustedKeys);
    const fieldOriginManifest = structuredClone(manifest);
    fieldOriginManifest.actions[0].risk = 'high';
    fieldOriginManifest.actions[0].assurance_class = 'software';
    const receiptKeys = mintSoftwareReceipt(FIELD_ORIGIN_ACTION.action_type, FIELD_ORIGIN_NOW);
    const gate = createGate({
      manifest: fieldOriginManifest,
      trustedKeys: [receiptKeys.publicKey],
      allowEphemeralStore: true,
      now: () => FIELD_ORIGIN_NOW_MS,
      requiredFieldOriginProfile: configuredProfile,
      fieldOriginTrustedKeys: configuredTrustedKeys,
      fieldOriginExecutionProgram: h.executionProgram,
    });

    configuredProfile.fields[1].role = 'bounded_data';
    configuredProfile.fields[1].allowed_origins = ['untrusted_bounded'];
    configuredTrustedKeys['key:mutation-field-origin'].issuer_id = 'rp:mutated-after-configuration';

    const check = async (annotations, profile = FIELD_ORIGIN_PROFILE) => {
      const { publicKey, receipt } = mintSoftwareReceipt(
        FIELD_ORIGIN_ACTION.action_type,
        FIELD_ORIGIN_NOW,
      );
      const localGate = createGate({
        manifest: fieldOriginManifest,
        trustedKeys: [publicKey],
        allowEphemeralStore: true,
        now: () => FIELD_ORIGIN_NOW_MS,
        requiredFieldOriginProfile: FIELD_ORIGIN_PROFILE,
        fieldOriginTrustedKeys: h.trustedKeys,
        fieldOriginExecutionProgram: h.executionProgram,
      });
      return localGate.check({
        selector: { protocol: 'mcp', tool: 'release_payment' },
        receipt,
        observedAction: FIELD_ORIGIN_ACTION,
        fieldOriginEvidence: signFieldOriginEvidence({
          evidence_id: `evidence:mutation:${crypto.randomUUID()}`,
          profile,
          observed_action: FIELD_ORIGIN_ACTION,
          observed_at: FIELD_ORIGIN_NOW,
          annotations,
        }, h.signer),
      });
    };

    const missing = await gate.check({
      selector: { protocol: 'mcp', tool: 'release_payment' },
      receipt: receiptKeys.receipt,
      observedAction: FIELD_ORIGIN_ACTION,
    });
    expect(missing).toMatchObject({
      allow: false,
      reason: 'field_origin_evidence_required',
      evidence: {
        field_origin: null,
        field_origin_program_binding: {
          node_id: 'payment-release',
          profile_id: FIELD_ORIGIN_PROFILE.profile_id,
        },
      },
    });

    const injected = await check(fieldOriginAnnotations({
      '/vendor_id': { origin_class: 'untrusted_bounded' },
    }));
    expect(injected).toMatchObject({
      allow: false,
      reason: 'field_origin_control_untrusted:/vendor_id',
      evidence: { field_origin: { accepted: false } },
    });

    const unknown = await check(fieldOriginAnnotations({
      '/vendor_id': { origin_class: 'unknown' },
    }));
    expect(unknown.reason).toBe('field_origin_unknown:/vendor_id');

    const substitutedProfile = {
      ...FIELD_ORIGIN_PROFILE,
      profile_id: 'profile:mutation-field-origin:substituted',
    };
    const substituted = await check(fieldOriginAnnotations(), substitutedProfile);
    expect(substituted.reason).toBe('field_origin_profile_mismatch');

    const admitted = await check(fieldOriginAnnotations());
    expect(admitted).toMatchObject({
      allow: true,
      reason: 'allow',
      evidence: {
        field_origin: { accepted: true },
        field_origin_program_binding: {
          node_id: 'payment-release',
          profile_id: FIELD_ORIGIN_PROFILE.profile_id,
        },
      },
    });
  });

  it('refuses incomplete field-origin trust and mismatched customer programs at configuration', () => {
    const h = fieldOriginMutationHarness();
    expect(() => createGate({
      requiredFieldOriginProfile: {} as any,
      fieldOriginTrustedKeys: h.trustedKeys,
      allowEphemeralStore: true,
    })).toThrow(/invalid requiredFieldOriginProfile/);
    expect(() => createGate({
      requiredFieldOriginProfile: FIELD_ORIGIN_PROFILE,
      allowEphemeralStore: true,
    })).toThrow(/requires pinned fieldOriginTrustedKeys/);
    for (const fieldOriginTrustedKeys of [null, [], 'key']) {
      expect(() => createGate({
        requiredFieldOriginProfile: FIELD_ORIGIN_PROFILE,
        fieldOriginTrustedKeys: fieldOriginTrustedKeys as any,
        allowEphemeralStore: true,
      })).toThrow(/requires pinned fieldOriginTrustedKeys/);
    }
    expect(() => createGate({
      requiredFieldOriginProfile: FIELD_ORIGIN_PROFILE,
      fieldOriginTrustedKeys: { invalid: {} } as any,
      allowEphemeralStore: true,
    })).toThrow(/invalid fieldOriginTrustedKeys/);
    expect(() => createGate({
      fieldOriginExecutionProgram: h.executionProgram,
      allowEphemeralStore: true,
    })).toThrow(/requires requiredFieldOriginProfile/);
    for (const fieldOriginExecutionProgram of [[], 'program', {}, { node_id: 1 }, { node_id: '' }]) {
      expect(() => createGate({
        requiredFieldOriginProfile: FIELD_ORIGIN_PROFILE,
        fieldOriginTrustedKeys: h.trustedKeys,
        fieldOriginExecutionProgram: fieldOriginExecutionProgram as any,
        allowEphemeralStore: true,
      })).toThrow(/fieldOriginExecutionProgram is invalid/);
    }
    expect(() => createGate({
      requiredFieldOriginProfile: FIELD_ORIGIN_PROFILE,
      fieldOriginTrustedKeys: h.trustedKeys,
      fieldOriginExecutionProgram: {
        node_id: 'payment-release',
        artifact: null,
        verification_options: {},
      },
      allowEphemeralStore: true,
    })).toThrow(/fieldOriginExecutionProgram refused/);
    expect(() => createGate({
      requiredFieldOriginProfile: FIELD_ORIGIN_PROFILE,
      fieldOriginTrustedKeys: h.trustedKeys,
      fieldOriginExecutionProgram: { ...h.executionProgram, node_id: 'missing-node' },
      allowEphemeralStore: true,
    })).toThrow(/does not pin the required field-origin profile/);

    expect(() => createGate({
      providerEntryGuard: 'not-a-function' as any,
      allowEphemeralStore: true,
    })).toThrow(/providerEntryGuard must be a function/);
    expect(() => createGate({
      providerEntryGuard: async () => ({ ok: true }),
      store: {
        async consume() { return true; },
        async reserve() { return true; },
        async commit() { return true; },
      } as any,
      allowEphemeralStore: true,
    })).toThrow(/requires a consumption store with release/);
  });
});

describe('mutation oracles for reliance parsing and signed material', () => {
  const {
    strictInstantMs, toMs, pubKeyB64u, spkiFingerprint, validateQuorumPolicy,
    digestHex, parseNonNegativeDecimal,
    decimalGreaterThan, decimalEqual, exactMaterial, decimalMaterial,
    signedActionMaterial,
  } = __relianceSecurityInternals;

  it('strictly parses RFC3339 instants across calendar and offset boundaries', () => {
    expect(Number.isFinite(strictInstantMs('2024-02-29T23:59:59Z'))).toBe(true);
    expect(Number.isFinite(strictInstantMs('2026-01-01T00:00:00+23:59'))).toBe(true);
    expect(Number.isFinite(strictInstantMs('2026-01-01T00:00:00-23:59'))).toBe(true);
    expect(strictInstantMs('2026-01-01T00:00:00+00:01')).toBe(
      Date.parse('2026-01-01T00:00:00+00:01'),
    );
    for (const invalid of [
      null, 0, '', '2026-01-01', '2026-02-29T00:00:00Z',
      '2026-01-01T24:00:00Z', '2026-01-01T00:60:00Z',
      '2026-01-01T00:00:60Z', '2026-01-01T00:00:00+24:00',
      '2026-01-01T00:00:00-24:00', '2026-01-01T00:00:00+00:60',
      '2026-01-01T00:00:00-00:60',
    ]) expect(Number.isNaN(strictInstantMs(invalid))).toBe(true);
  });

  it('normalizes all supported evaluation-time and key/digest forms exactly', () => {
    const now = vi.spyOn(Date, 'now').mockReturnValue(123456);
    expect(toMs(undefined)).toBe(123456);
    now.mockRestore();
    expect(toMs(new Date(789))).toBe(789);
    expect(Number.isNaN(toMs(new Date('invalid')))).toBe(true);
    expect(toMs(0)).toBe(0);
    expect(Number.isNaN(toMs(Number.POSITIVE_INFINITY))).toBe(true);
    expect(Number.isNaN(toMs(null))).toBe(true);
    expect(Number.isNaN(toMs(true))).toBe(true);
    expect(Number.isNaN(toMs({}))).toBe(true);
    expect(pubKeyB64u('key')).toBe('key');
    expect(pubKeyB64u({ public_key: 'nested' })).toBe('nested');
    expect(pubKeyB64u({ public_key: 1 })).toBeNull();
    expect(pubKeyB64u(null)).toBeNull();
    expect(digestHex(`SHA256:${'AB'.repeat(32)}`)).toBe('ab'.repeat(32));
    expect(digestHex('ab'.repeat(32))).toBe('ab'.repeat(32));
    expect(digestHex('sha256:abc')).toBeNull();
    expect(digestHex(null)).toBeNull();
  });

  it('canonicalizes valid SPKI keys and refuses every malformed key shape', () => {
    const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const der = publicKey.export({ type: 'spki', format: 'der' });
    const encoded = der.toString('base64url');
    const expected = crypto.createHash('sha256').update(der).digest('hex');
    expect(spkiFingerprint(encoded)).toBe(expected);
    expect(spkiFingerprint(encoded)).toMatch(/^[0-9a-f]{64}$/);
    for (const malformed of [null, undefined, '', 'not-an-spki', 0, {}, []]) {
      expect(spkiFingerprint(malformed)).toBeNull();
    }
  });

  it('validates every pinned quorum-policy field at exact boundaries', () => {
    const validThreshold = {
      mode: 'threshold',
      required: 2,
      distinct_humans: true,
      window_sec: 60,
      approvers: [
        { role: 'requester', approver: 'alice' },
        { role: 'reviewer', approver: 'bob' },
      ],
    };
    const validOrdered = {
      mode: 'ordered',
      distinct_humans: true,
      approvers: [{ role: 'reviewer', approver: 'alice' }],
    };
    expect(validateQuorumPolicy(validThreshold)).toEqual([]);
    expect(validateQuorumPolicy(validOrdered)).toEqual([]);

    for (const malformed of [null, undefined, false, 0, 'policy', []]) {
      expect(validateQuorumPolicy(malformed)).toEqual(['quorum_policy must be an object']);
    }

    const cases = [
      [{ ...validThreshold, mode: 'other' }, 'quorum_policy.mode must be threshold or ordered'],
      [{ ...validThreshold, approvers: null }, 'quorum_policy.approvers must name at least one role and approver'],
      [{ ...validThreshold, approvers: [] }, 'quorum_policy.approvers must name at least one role and approver'],
      [{ ...validThreshold, approvers: [null] }, 'quorum_policy.approvers must name at least one role and approver'],
      [{ ...validThreshold, approvers: [{ role: 1, approver: 'alice' }] }, 'quorum_policy.approvers must name at least one role and approver'],
      [{ ...validThreshold, approvers: [{ role: '', approver: 'alice' }] }, 'quorum_policy.approvers must name at least one role and approver'],
      [{ ...validThreshold, approvers: [{ role: 'reviewer', approver: 1 }] }, 'quorum_policy.approvers must name at least one role and approver'],
      [{ ...validThreshold, approvers: [{ role: 'reviewer', approver: '' }] }, 'quorum_policy.approvers must name at least one role and approver'],
      [{ ...validThreshold, required: 1 }, 'quorum_policy.required must be an integer from 2 through the roster size'],
      [{ ...validThreshold, required: 2.5 }, 'quorum_policy.required must be an integer from 2 through the roster size'],
      [{ ...validThreshold, required: 3 }, 'quorum_policy.required must be an integer from 2 through the roster size'],
      [{ ...validThreshold, distinct_humans: false }, 'quorum_policy.distinct_humans cannot be false for reliance'],
      [{ ...validThreshold, window_sec: 0 }, 'quorum_policy.window_sec must be a positive safe integer'],
      [{ ...validThreshold, window_sec: -1 }, 'quorum_policy.window_sec must be a positive safe integer'],
      [{ ...validThreshold, window_sec: 1.5 }, 'quorum_policy.window_sec must be a positive safe integer'],
    ];
    for (const [policy, issue] of cases) {
      expect(validateQuorumPolicy(policy)).toContain(issue);
    }
    expect(validateQuorumPolicy({ ...validThreshold, required: 2, window_sec: 1 })).toEqual([]);
    expect(validateQuorumPolicy({ ...validThreshold, window_sec: undefined })).toEqual([]);
  });

  it('surfaces pinned quorum-policy validation through the reliance profile', () => {
    const minimal = { '@type': RELIANCE_PROFILE_VERSION };
    const valid = {
      mode: 'threshold', required: 2, distinct_humans: true,
      approvers: [
        { role: 'requester', approver: 'alice' },
        { role: 'reviewer', approver: 'bob' },
      ],
    };
    expect(validateRelianceProfile({ ...minimal, quorum_policy: valid })).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({ ...minimal, quorum_policy: { ...valid, distinct_humans: false } })).toEqual({
      ok: false,
      issues: ['quorum_policy.distinct_humans cannot be false for reliance'],
    });
  });

  it('compares non-negative decimal material without scale or syntax ambiguity', () => {
    expect(parseNonNegativeDecimal(0)).toEqual({ coefficient: 0n, scale: 0 });
    expect(parseNonNegativeDecimal('001')).toBeNull();
    expect(parseNonNegativeDecimal('1.230')).toEqual({ coefficient: 1230n, scale: 3 });
    for (const invalid of [-1, Number.NaN, Number.POSITIVE_INFINITY, '-1', '+1', '1e2', '1.', '.1', '', null]) {
      expect(parseNonNegativeDecimal(invalid)).toBeNull();
    }
    expect(decimalGreaterThan('1.01', '1.001')).toBe(true);
    expect(decimalGreaterThan('1.001', '1.01')).toBe(false);
    expect(decimalGreaterThan('1.0', '1.00')).toBe(false);
    expect(decimalGreaterThan('bad', '1')).toBeNull();
    expect(decimalEqual('1.0', '1.00')).toBe(true);
    expect(decimalEqual('1.01', '1.00')).toBe(false);
    expect(decimalEqual('bad', '1')).toBeNull();
  });

  it('detects exact and decimal ambiguity, including empty and invalid sets', () => {
    expect(exactMaterial([])).toEqual({ value: null, ambiguous: false });
    expect(exactMaterial([null, undefined])).toEqual({ value: null, ambiguous: false });
    expect(exactMaterial(['x', 'x'])).toEqual({ value: 'x', ambiguous: false });
    expect(exactMaterial(['x', 'y'])).toEqual({ value: 'x', ambiguous: true });
    expect(decimalMaterial([])).toEqual({ value: null, ambiguous: false });
    expect(decimalMaterial([null])).toEqual({ value: null, ambiguous: false });
    expect(decimalMaterial(['1.0', '1.00'])).toEqual({ value: '1.0', ambiguous: false });
    expect(decimalMaterial(['1.0', '2.0'])).toEqual({ value: '1.0', ambiguous: true });
    expect(decimalMaterial(['bad'])).toEqual({ value: null, ambiguous: true });
  });

  it('extracts only signed authority material and marks every conflicting source', () => {
    const contexts = [
      { policy_hash: 'sha256:p', organization_id: 'org' },
      { policy_hash: 'sha256:p', organization_id: 'org' },
    ];
    expect(signedActionMaterial({ action: {
      action_type: 'wire.release', amount_usd: '10.00',
      policy_hash: 'sha256:p', organization_id: 'org',
    } }, contexts)).toEqual({
      action_type: 'wire.release', amount: '10.00', currency: 'USD',
      organization_id: 'org', policy_hash: 'sha256:p', ambiguous: false,
    });
    expect(signedActionMaterial({ action: {
      action_type: 'wire.release', parameters: { amount: '10', currency: 'EUR' },
      policy_hash: 'sha256:p', organization_id: 'org',
    } }, contexts)).toMatchObject({ amount: '10', currency: 'EUR', ambiguous: false });
    expect(signedActionMaterial({ action: {
      action_type: 'wire.release', amount: '1', parameters: { amount: '2' },
      currency: 'USD', policy_hash: 'sha256:p', organization_id: 'org',
    } }, contexts).ambiguous).toBe(true);
    expect(signedActionMaterial({ action: {
      action_type: 'wire.release', amount: '1', currency: 'USD',
      policy_hash: 'sha256:other', organization_id: 'other',
    } }, contexts).ambiguous).toBe(true);
    expect(signedActionMaterial({}, [])).toEqual({
      action_type: null, amount: null, currency: null,
      organization_id: null, policy_hash: null, ambiguous: false,
    });
  });

  it('validates each reliance-profile field independently and preserves optionality', () => {
    const minimal = { '@type': RELIANCE_PROFILE_VERSION };
    expect(validateRelianceProfile(minimal)).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({ ...minimal, required_assurance: 'signed' })).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({ ...minimal, required_assurance: 'class_a' })).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({ ...minimal, required_assurance: 'quorum' })).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({ ...minimal, required_authority: false })).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({ ...minimal, required_evidence: [] })).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({
      ...minimal,
      required_evidence: ['receipt', 'class_a_or_quorum', 'authority_proof', 'consumption_proof'],
    })).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({ ...minimal, accepted_issuer_keys: [] })).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({ ...minimal, accepted_registry_keys: [] })).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({ ...minimal, accepted_policy_hashes: [] })).toEqual({ ok: true, issues: [] });
    expect(validateRelianceProfile({ ...minimal, max_revocation_staleness_sec: 0 })).toEqual({ ok: true, issues: [] });

    expect(validateRelianceProfile('profile')).toEqual({ ok: false, issues: ['profile is not an object'] });
    expect(validateRelianceProfile([])).toEqual({ ok: false, issues: ['profile is not an object'] });
    expect(validateRelianceProfile({ ...minimal, required_authority: 0 }).issues).toEqual([
      'required_authority must be a boolean',
    ]);
    expect(validateRelianceProfile({ ...minimal, required_evidence: null }).issues).toEqual([
      'required_evidence must be an array',
    ]);
    expect(validateRelianceProfile({ ...minimal, required_evidence: [null] }).issues).toEqual([
      'unsupported required_evidence entry: null',
    ]);
    expect(validateRelianceProfile({ ...minimal, accepted_issuer_keys: [null] }).issues).toEqual([
      'accepted_issuer_keys contains an invalid key entry',
    ]);
    expect(validateRelianceProfile({ ...minimal, accepted_policy_hashes: ['good', ''] }).issues).toEqual([
      'accepted_policy_hashes contains an invalid policy hash',
    ]);
  });

  it('requires every authority-registry pin field with exact epoch and digest boundaries', () => {
    const minimal = { '@type': RELIANCE_PROFILE_VERSION };
    const validPin = {
      issuer_id: 'registry', organization_id: 'org', public_key: 'spki', min_epoch: 0,
      registry_head: `sha256:${'ab'.repeat(32)}`,
    };
    expect(validateRelianceProfile({ ...minimal, accepted_registry_keys: [validPin] })).toEqual({ ok: true, issues: [] });
    for (const invalidPin of [
      { ...validPin, issuer_id: '' },
      { ...validPin, issuer_id: 1 },
      { ...validPin, organization_id: '' },
      { ...validPin, organization_id: 1 },
      { ...validPin, public_key: 1 },
      { ...validPin, min_epoch: -1 },
      { ...validPin, min_epoch: 0.5 },
      { ...validPin, registry_head: `${'ab'.repeat(32)}` },
      { ...validPin, registry_head: `xsha256:${'ab'.repeat(32)}` },
      { ...validPin, registry_head: `sha256:${'ab'.repeat(32)}x` },
      { ...validPin, registry_head: 1 },
    ]) {
      expect(validateRelianceProfile({ ...minimal, accepted_registry_keys: [invalidPin] }).issues).toEqual([
        'accepted_registry_keys contains an invalid key entry',
      ]);
    }
  });
});

describe('mutation oracles for reliance helper internals', () => {
  const {
    toMs, pubKeyB64u, validateQuorumPolicy, parseNonNegativeDecimal,
    exactMaterial, decimalMaterial, signedActionMaterial,
  } = __relianceSecurityInternals;

  it('parses instant STRINGS through the strict grammar, not numeric coercion', () => {
    // `toMs` must reach strictInstantMs for strings. Coercing a string with
    // Number.isFinite, or refusing every string, silently makes every
    // string-valued evaluation time unparseable and fails the whole packet.
    expect(toMs('2026-01-01T00:00:00Z')).toBe(Date.parse('2026-01-01T00:00:00Z'));
    expect(toMs('2026-06-09T17:21:04+05:30')).toBe(Date.parse('2026-06-09T17:21:04+05:30'));
    expect(toMs('2026-06-09T17:21:04.500Z')).toBe(Date.parse('2026-06-09T17:21:04.500Z'));
    expect(Number.isNaN(toMs('2026-01-01'))).toBe(true);
    expect(Number.isNaN(toMs('2026-01-01T00:00:00+24:00'))).toBe(true);
    expect(Number.isNaN(toMs('1767225600000'))).toBe(true);
  });

  it('accepts a public key only from a string or a genuine object carrier', () => {
    // typeof 'function' is not 'object'; a callable carrying a public_key
    // property must not be mistaken for a pinned key record.
    const callableCarrier = Object.assign(() => {}, { public_key: 'fn-key' });
    expect(pubKeyB64u(callableCarrier)).toBeNull();
    expect(pubKeyB64u({ public_key: 'object-key' })).toBe('object-key');
    expect(pubKeyB64u('raw-key')).toBe('raw-key');
  });

  it('rejects a roster where only SOME approver entries are malformed', () => {
    const partiallyMalformed = {
      mode: 'threshold',
      required: 2,
      distinct_humans: true,
      approvers: [
        { role: 'controller', approver: 'alice' },
        { role: 'treasurer', approver: '' },
      ],
    };
    expect(validateQuorumPolicy(partiallyMalformed)).toContain(
      'quorum_policy.approvers must name at least one role and approver',
    );
    expect(validateQuorumPolicy({
      ...partiallyMalformed,
      approvers: [{ role: '', approver: 'alice' }, { role: 'treasurer', approver: 'bob' }],
    })).toContain('quorum_policy.approvers must name at least one role and approver');
  });

  it('refuses amounts carried by non-strings that merely stringify to a decimal', () => {
    // Only a number or a string is decimal material. Anything else that happens
    // to coerce to "100" must not become a signed amount.
    expect(parseNonNegativeDecimal({ toString: () => '100' })).toBeNull();
    expect(parseNonNegativeDecimal(['100'])).toBeNull();
    expect(parseNonNegativeDecimal(true)).toBeNull();
    expect(parseNonNegativeDecimal(undefined)).toBeNull();
    expect(parseNonNegativeDecimal('100')).toEqual({ coefficient: 100n, scale: 0 });
    expect(parseNonNegativeDecimal(100)).toEqual({ coefficient: 100n, scale: 0 });
  });

  it('drops absent candidates before choosing exact material', () => {
    // A null/undefined slot is an ABSENT source, never a conflicting value.
    expect(exactMaterial([null, 'x'])).toEqual({ value: 'x', ambiguous: false });
    expect(exactMaterial([undefined, null, 'x', 'x'])).toEqual({ value: 'x', ambiguous: false });
    expect(exactMaterial([null, 'x', 'y'])).toEqual({ value: 'x', ambiguous: true });
  });

  it('refuses decimal material when ANY present candidate is unparsable', () => {
    expect(decimalMaterial(['1', 'bad'])).toEqual({ value: null, ambiguous: true });
    expect(decimalMaterial(['bad', '1'])).toEqual({ value: null, ambiguous: true });
    expect(decimalMaterial(['1', '1.00', 'bad'])).toEqual({ value: null, ambiguous: true });
  });

  it('tolerates absent approval contexts when reading signed material', () => {
    // Contexts are attacker-shaped input; a null entry must contribute nothing
    // rather than throwing out of the kernel.
    expect(signedActionMaterial(
      { action: { action_type: 'wire.release', policy_hash: 'sha256:p', organization_id: 'org' } },
      [null, undefined],
    )).toEqual({
      action_type: 'wire.release', amount: null, currency: null,
      organization_id: 'org', policy_hash: 'sha256:p', ambiguous: false,
    });
    expect(signedActionMaterial({ action: { action_type: 'wire.release' } }, [null]))
      .toMatchObject({ organization_id: null, policy_hash: null, ambiguous: false });
  });

  it('reads organization material out of the approval contexts themselves', () => {
    expect(signedActionMaterial({ action: { action_type: 'a' } }, [{ organization_id: 'from-context' }]))
      .toMatchObject({ organization_id: 'from-context', ambiguous: false });
    // An organization conflict alone — nothing else disagreeing — is ambiguous.
    expect(signedActionMaterial(
      { action: { action_type: 'a', organization_id: 'signed-org', policy_hash: 'sha256:p' } },
      [{ organization_id: 'other-org', policy_hash: 'sha256:p' }],
    )).toMatchObject({ organization_id: 'signed-org', ambiguous: true });
  });
});

describe('mutation oracles for quorum approval-context admission', () => {
  const sha256hex = (s: string) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
  const leafHashV2 = (p: string) => crypto.createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x00]), Buffer.from(p, 'utf8')])).digest('hex');
  const hashPairV2 = (l: string, r: string) => crypto.createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x01]), Buffer.from(l, 'utf8'), Buffer.from(r, 'utf8')])).digest('hex');
  const ed25519 = () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    return { privateKey, pub: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') };
  };
  const p256 = () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    return { privateKey, pub: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') };
  };
  const rpId = 'www.emiliaprotocol.ai';
  function webauthnForDigest(privateKey, digestHex) {
    const challenge = Buffer.from(digestHex, 'hex').toString('base64url');
    const clientDataJSON = Buffer.from(JSON.stringify({
      type: 'webauthn.get', challenge, origin: `https://${rpId}`,
    }), 'utf8');
    const authData = Buffer.concat([
      crypto.createHash('sha256').update(rpId).digest(), Buffer.from([0x05]), Buffer.from([0, 0, 0, 0]),
    ]);
    const signedData = Buffer.concat([authData, crypto.createHash('sha256').update(clientDataJSON).digest()]);
    return {
      authenticator_data: authData.toString('base64url'),
      client_data_json: clientDataJSON.toString('base64url'),
      signature: crypto.sign('sha256', signedData, privateKey).toString('base64url'),
    };
  }

  // A genuinely satisfied two-device quorum, plus whatever extra members the
  // caller wants to smuggle in.
  function quorumPacket(extraMembers: any[]) {
    const controllerKey = ed25519();
    const cfoKey = ed25519();
    const logKey = ed25519();
    const action = {
      ep_version: '1.0', action_type: 'wire.release', organization_id: 'acme',
      target: { system: 'treasury.example', resource: 'wire/8841' },
      parameters: { amount: '50000.00', currency: 'USD' },
      initiator: 'ep:entity:agent-recon-7', policy_id: 'ep:policy:wires-over-100k@v12',
      requested_at: '2026-06-09T17:21:04Z',
    };
    const actionHash = `sha256:${sha256hex(canonicalize(action))}`;
    const baseCtx = {
      ep_version: '1.0', context_type: 'ep.signoff.v1', action_hash: actionHash,
      policy_id: 'ep:policy:wires-over-100k@v12', policy_hash: 'sha256:77ab1234',
      initiator: action.initiator, required_approvals: 2,
      issued_at: '2026-06-09T17:21:05Z', expires_at: '2026-06-09T17:36:05Z',
    };
    const ctx1 = { ...baseCtx, approver: 'ep:approver:jchen-controller', approver_index: 1, nonce: 'n-1' };
    const ctx2 = { ...baseCtx, approver: 'ep:approver:mrios-cfo', approver_index: 2, nonce: 'n-2' };
    const d1 = sha256hex(canonicalize(ctx1));
    const d2 = sha256hex(canonicalize(ctx2));
    const receipt: any = {
      receipt_id: 'ep:receipt:01JQUORUM', action, action_hash: actionHash, contexts: [ctx1, ctx2],
      signoffs: [
        {
          context_hash: `sha256:${d1}`, key_class: 'B', approver_key_id: 'ep:key:controller#1',
          signature: crypto.sign(null, Buffer.from(d1, 'hex'), controllerKey.privateKey).toString('base64url'),
          signed_at: '2026-06-09T17:24:40Z',
        },
        {
          context_hash: `sha256:${d2}`, key_class: 'B', approver_key_id: 'ep:key:controller#2',
          signature: crypto.sign(null, Buffer.from(d2, 'hex'), cfoKey.privateKey).toString('base64url'),
          signed_at: '2026-06-09T17:25:01Z',
        },
      ],
      consumption: { nonce: 'n-consume', state: 'COMMITTED', committed_at: '2026-06-09T17:25:02Z' },
    };
    const leaf = leafHashV2(canonicalize(receipt));
    const sibling1 = sha256hex('other-leaf-1');
    const sibling2 = sha256hex('other-subtree');
    const checkpoint = {
      tree_size: 4, root_hash: `sha256:${hashPairV2(hashPairV2(leaf, sibling1), sibling2)}`,
      log_key_id: 'ep:log:test#1', merkle_alg: 'EP-MERKLE-v2',
    };
    receipt.log_proof = {
      alg: 'EP-MERKLE-v2', leaf_hash: `sha256:${leaf}`, leaf_index: 0,
      inclusion_path: [{ hash: sibling1, position: 'right' }, { hash: sibling2, position: 'right' }],
      checkpoint: {
        ...checkpoint,
        log_signature: crypto.sign(
          null, crypto.createHash('sha256').update(canonicalize(checkpoint), 'utf8').digest(), logKey.privateKey,
        ).toString('base64url'),
      },
    };

    const firstDevice = p256();
    const secondDevice = p256();
    const quorumCtx = (nonce: string, approver: string) => ({
      ep_version: '1.0', context_type: 'ep.signoff.v1', action_hash: actionHash,
      policy_hash: 'sha256:77ab1234', nonce, approver, initiator: 'ep:entity:agent-recon-7',
      issued_at: '2026-06-09T17:24:00Z', expires_at: '2026-06-09T17:36:00Z',
    });
    const qc1 = quorumCtx('q-1', 'ep:approver:quorum-one');
    const qc2 = quorumCtx('q-2', 'ep:approver:quorum-two');
    const member = (role: string, context: any, key: any) => ({
      role,
      approver_public_key: key.pub,
      signoff: {
        '@type': 'ep.signoff.webauthn', context,
        webauthn: webauthnForDigest(key.privateKey, sha256hex(canonicalize(context))),
      },
    });
    const policy = {
      mode: 'threshold', required: 2, distinct_humans: true, window_sec: 300,
      approvers: [
        { role: 'controller', approver: qc1.approver },
        { role: 'treasurer', approver: qc2.approver },
      ],
    };
    const pinnedKey = (approverId: string, publicKey: string) => ({
      approver_id: approverId, public_key: publicKey, key_class: 'A',
      valid_from: '2026-01-01T00:00:00Z', valid_to: '2027-01-01T00:00:00Z',
    });
    return {
      input: {
        action: { action_hash: actionHash },
        receipt,
        quorum: {
          '@type': 'ep.quorum', action_hash: actionHash, policy,
          members: [member('controller', qc1, firstDevice), member('treasurer', qc2, secondDevice), ...extraMembers],
        },
        now: '2026-06-09T17:30:00Z',
        relying_party_profile: {
          '@type': RELIANCE_PROFILE_VERSION, required_assurance: 'quorum',
          accepted_issuer_keys: [logKey.pub], quorum_policy: structuredClone(policy),
        },
      },
      opts: {
        approverKeys: {
          'ep:key:controller#1': { ...pinnedKey('ep:approver:jchen-controller', controllerKey.pub), key_class: 'B' },
          'ep:key:controller#2': { ...pinnedKey('ep:approver:mrios-cfo', cfoKey.pub), key_class: 'B' },
          'ep:key:quorum#1': pinnedKey(qc1.approver, firstDevice.pub),
          'ep:key:quorum#2': pinnedKey(qc2.approver, secondDevice.pub),
        },
        logPublicKey: logKey.pub,
        rpId,
        allowedOrigins: [`https://${rpId}`],
        isConsumed: () => false,
      },
    };
  }

  it('relies on a genuine two-device quorum', () => {
    const { input, opts } = quorumPacket([]);
    const result = evaluateReliance(input, opts);
    expect(result.checks.assurance).toBe('quorum');
    expect(result.verdict).toBe('rely');
  });

  it('refuses a quorum that holds a member whose signoff context is not an object', () => {
    // Every member must be an approval, and only an OBJECT can carry one. The
    // document is judged as presented: the kernel never drops a member to reach
    // a satisfied quorum, and a null context never throws out of it.
    for (const context of ['approved', 42, true, null, undefined]) {
      const { input, opts } = quorumPacket([{
        role: 'ghost', approver_public_key: 'not-a-real-spki',
        signoff: { '@type': 'ep.signoff.webauthn', context },
      }]);
      const result = evaluateReliance(input, opts);
      expect(result.checks.assurance).toBe(false);
      expect(result.verdict).toBe('do_not_rely_quorum_unsatisfied');
      // The same holds when the ghost borrows a key the directory pins.
      const [first] = input.quorum.members;
      input.quorum.members[2] = { ...input.quorum.members[2], approver_public_key: first.approver_public_key };
      expect(evaluateReliance(input, opts).verdict).toBe('do_not_rely_quorum_unsatisfied');
    }
  });
});

describe('mutation oracles for authority normalization and delegation', () => {
  const { strictInstantMs, meetsAssurance, checkDelegation } = __authoritySecurityInternals;

  it('uses strict authority time and the complete assurance ordering', () => {
    expect(Number.isFinite(strictInstantMs('2024-02-29T00:00:00-23:59'))).toBe(true);
    for (const invalid of [null, '2025-02-29T00:00:00Z', '2026-01-01T00:00:00-24:00', '2026-01-01T00:00:00-00:60']) {
      expect(Number.isNaN(strictInstantMs(invalid))).toBe(true);
    }
    expect(meetsAssurance('A', 'A')).toBe(true);
    expect(meetsAssurance('A', 'B')).toBe(true);
    expect(meetsAssurance('B', 'A')).toBe(false);
    expect(meetsAssurance('C', 'C')).toBe(true);
    expect(meetsAssurance('A', null)).toBe(true);
    expect(meetsAssurance('X', 'A')).toBe(false);
    expect(meetsAssurance('A', 'X')).toBe(false);
  });

  it('normalizes and binds every authority field without truthy fallbacks', () => {
    expect(normalizeAuthorityRecord(null)).toBeNull();
    expect(normalizeAuthorityRecord({
      authority_id: '', subject_type: '', subject_ref: '', organization_id: '', role: '',
      assurance_class: '', status: '', valid_from: '', valid_to: '', revoked_at: '',
      scope: 'wire.release', max_amount_usd: '0', currency: '', delegation_parent: '', policy_hash: '',
    })).toEqual({
      authority_id: '', subject_type: '', subject_ref: '', organization_id: '', role: '',
      assurance_class: '', status: '', valid_from: '', valid_to: '', revoked_at: '',
      action_scopes: ['wire.release'], max_amount_usd: 0, currency: '', delegation_parent: '', policy_hash: '',
    });
    const core = authorityResultCore({
      action_type: '', amount: 0, authority_id: '', currency: '', issued_at: '',
      max_amount_usd: 0, policy_hash: '', registry_epoch: 0, role: '', scope: [],
      subject_ref: '', verdict: 'authorized',
    });
    expect(core).toEqual({
      '@version': 'EP-AUTHORITY-REGISTRY-v1', action_type: '', amount: 0,
      authority_id: '', currency: '', issued_at: '', max_amount_usd: 0,
      policy_hash: '', registry_epoch: 0, role: '', scope: [], subject_ref: '', verdict: 'authorized',
    });
    expect(authorityBinding({
      authority_id: '', verdict: 'authorized', registry_head: '', registry_epoch: 0, policy_hash: '',
    })).toMatchObject({
      authority_id: '', authority_verdict: 'authorized', authority_registry_head: '',
      authority_registry_epoch: 0, policy_hash: '',
    });

    const populatedCore = authorityResultCore({
      action_type: 'wire.release', amount: 10, authority_id: 'authority', currency: 'USD',
      issued_at: '2026-07-10T00:00:00Z', max_amount_usd: 20, policy_hash: 'sha256:policy',
      registry_epoch: 7, role: 'cfo', scope: ['wire.release'], subject_ref: 'alice',
      verdict: 'authorized',
    });
    expect(populatedCore).toEqual({
      '@version': 'EP-AUTHORITY-REGISTRY-v1', action_type: 'wire.release', amount: 10,
      authority_id: 'authority', currency: 'USD', issued_at: '2026-07-10T00:00:00Z',
      max_amount_usd: 20, policy_hash: 'sha256:policy', registry_epoch: 7, role: 'cfo',
      scope: ['wire.release'], subject_ref: 'alice', verdict: 'authorized',
    });
    expect(authorityBinding({
      ...populatedCore, registry_head: `sha256:${'11'.repeat(32)}`,
    })).toMatchObject({
      authority_id: 'authority', authority_verdict: 'authorized',
      authority_registry_head: `sha256:${'11'.repeat(32)}`,
      authority_registry_epoch: 7, policy_hash: 'sha256:policy',
    });

    expect(normalizeAuthorityRecord({
      authority_id: 'authority', subject_type: 'human', subject_ref: 'alice', organization_id: 'org',
      role: 'cfo', assurance_class: 'A', status: 'active', valid_from: 'from', valid_to: 'to',
      revoked_at: 'revoked', action_scopes: ['wire.release'], max_amount_usd: 25, currency: 'EUR',
      delegation_parent: 'parent', policy_hash: 'sha256:policy',
    })).toEqual({
      authority_id: 'authority', subject_type: 'human', subject_ref: 'alice', organization_id: 'org',
      role: 'cfo', assurance_class: 'A', status: 'active', valid_from: 'from', valid_to: 'to',
      revoked_at: 'revoked', action_scopes: ['wire.release'], max_amount_usd: 25, currency: 'EUR',
      delegation_parent: 'parent', policy_hash: 'sha256:policy',
    });
  });

  it('checks every monotone delegation dimension at exact boundaries', () => {
    const at = '2026-07-10T00:00:00Z';
    const root = {
      authority_id: 'root', organization_id: 'org', status: 'active',
      valid_from: at, valid_to: at, action_scopes: ['wire.release'],
      max_amount_usd: 100, currency: 'USD', policy_hash: 'sha256:p', assurance_class: 'A',
    };
    const leaf = {
      authority_id: 'leaf', organization_id: 'org', delegation_parent: 'root',
      action_scopes: ['wire.release'], max_amount_usd: 100, currency: 'USD',
      policy_hash: 'sha256:p', assurance_class: 'A',
    };
    expect(checkDelegation(leaf, () => root, at)).toEqual({ ok: true });
    expect(checkDelegation({ ...leaf, delegation_parent: null }, () => null, at)).toEqual({ ok: true });
    expect(checkDelegation(leaf, () => null, at)).toEqual({ ok: false, detail: 'delegation_parent_missing' });
    expect(checkDelegation(leaf, () => ({ ...root, authority_id: 'leaf' }), at)).toEqual({ ok: false, detail: 'delegation_cycle' });
    expect(checkDelegation(leaf, () => ({ ...root, organization_id: 'other' }), at)).toEqual({ ok: false, detail: 'delegation_organization_mismatch' });
    expect(checkDelegation(leaf, () => ({ ...root, revoked_at: at }), at)).toEqual({ ok: false, detail: 'delegation_parent_revoked' });
    expect(checkDelegation(leaf, () => ({ ...root, valid_from: 'bad' }), at)).toEqual({ ok: false, detail: 'delegation_parent_invalid_window' });
    expect(checkDelegation(leaf, () => ({ ...root, valid_from: '2026-07-10T00:00:01Z' }), at)).toEqual({ ok: false, detail: 'delegation_parent_not_yet_valid' });
    expect(checkDelegation(leaf, () => ({ ...root, valid_to: '2026-07-09T23:59:59Z' }), at)).toEqual({ ok: false, detail: 'delegation_parent_expired' });
    expect(checkDelegation({ ...leaf, action_scopes: null }, () => root, at)).toEqual({ ok: false, detail: 'delegation_scope_widened' });
    expect(checkDelegation({ ...leaf, action_scopes: ['other'] }, () => root, at)).toEqual({ ok: false, detail: 'delegation_scope_widened' });
    expect(checkDelegation({ ...leaf, max_amount_usd: 101 }, () => root, at)).toEqual({ ok: false, detail: 'delegation_amount_widened' });
    expect(checkDelegation({ ...leaf, currency: 'EUR' }, () => root, at)).toEqual({ ok: false, detail: 'delegation_amount_widened' });
    expect(checkDelegation({ ...leaf, policy_hash: null }, () => root, at)).toEqual({ ok: false, detail: 'delegation_policy_widened' });
    expect(checkDelegation({ ...leaf, assurance_class: 'X' }, () => root, at)).toEqual({ ok: false, detail: 'delegation_assurance_widened' });
    expect(checkDelegation({ ...leaf, max_amount_usd: 0 }, () => ({ ...root, max_amount_usd: 0 }), at)).toEqual({ ok: true });
    expect(checkDelegation({ ...leaf, max_amount_usd: -1 }, () => root, at)).toEqual({ ok: false, detail: 'delegation_amount_widened' });
    expect(checkDelegation(leaf, () => ({ ...root, max_amount_usd: -1 }), at)).toEqual({ ok: false, detail: 'delegation_amount_widened' });
    expect(checkDelegation(leaf, () => ({ ...root, action_scopes: null }), at)).toEqual({ ok: true });
    expect(checkDelegation(leaf, () => ({ ...root, policy_hash: null }), at)).toEqual({ ok: true });
  });

  it('binds every authority verdict field and fails closed for absent context shapes', () => {
    const snapshot = { epoch: 7, head: `sha256:${'22'.repeat(32)}` };
    const record = {
      authority_id: 'authority', subject_ref: 'alice', organization_id: 'org', role: 'cfo',
      status: 'active', assurance_class: 'A', action_scopes: ['wire.release'],
      max_amount_usd: 50, currency: 'USD', policy_hash: 'sha256:policy',
      valid_from: '2026-01-01T00:00:00Z', valid_to: '2027-01-01T00:00:00Z',
    };
    const input = {
      organization_id: 'org', approver_id: 'alice', action_type: 'wire.release', amount: 50,
      currency: 'USD', policy_hash: 'sha256:policy', issued_at: '2026-07-10T00:00:00Z',
      expected_min_epoch: 7, requiredAssurance: 'A', required_role: 'cfo',
    };
    expect(evaluateAuthorityVerdict({ record, snapshot, unavailable: false }, input)).toEqual({
      action_type: 'wire.release', amount: 50, currency: 'USD', issued_at: '2026-07-10T00:00:00Z',
      policy_hash: 'sha256:policy', subject_ref: 'alice', registry_epoch: 7,
      registry_head: snapshot.head, authority_id: 'authority', role: 'cfo', scope: ['wire.release'],
      max_amount_usd: 50, verdict: 'authorized', authorized: true, detail: 'ok', assurance_class: 'A',
    });

    for (const ctx of [undefined, null, {}, { snapshot: null }, { unavailable: true, snapshot }]) {
      const result = evaluateAuthorityVerdict(ctx, input);
      expect(result).toMatchObject({
        verdict: 'registry_unavailable', authorized: false,
        registry_epoch: null, registry_head: null,
      });
    }
    const noInput = evaluateAuthorityVerdict({ snapshot }, null);
    expect(noInput).toMatchObject({
      action_type: null, amount: null, currency: null, issued_at: null,
      policy_hash: null, subject_ref: null, registry_epoch: 7,
      registry_head: snapshot.head, verdict: 'unknown_authority', authorized: false,
    });
    expect(evaluateAuthorityVerdict({ snapshot, record }, []).verdict).toBe('unknown_authority');
  });

  it('rejects every unprovable amount component and accepts exact zero', () => {
    const snapshot = { epoch: 1, head: `sha256:${'33'.repeat(32)}` };
    const baseRecord = {
      authority_id: 'authority', subject_ref: 'alice', organization_id: 'org', status: 'active',
      assurance_class: 'A', action_scopes: ['wire.release'], max_amount_usd: 0, currency: 'USD',
    };
    const baseInput = {
      organization_id: 'org', approver_id: 'alice', action_type: 'wire.release', amount: 0,
      currency: 'USD', issued_at: '2026-07-10T00:00:00Z', requiredAssurance: 'A',
    };
    expect(evaluateAuthorityVerdict({ snapshot, record: baseRecord }, baseInput).verdict).toBe('authorized');
    for (const max_amount_usd of [-1, Number.NaN, Number.POSITIVE_INFINITY]) {
      const result = evaluateAuthorityVerdict({ snapshot, record: { ...baseRecord, max_amount_usd } }, baseInput);
      expect(result).toMatchObject({ verdict: 'amount_exceeded', detail: 'amount_or_ceiling_unprovable' });
    }
    for (const amount of [-1, Number.NaN, Number.POSITIVE_INFINITY]) {
      const result = evaluateAuthorityVerdict({ snapshot, record: baseRecord }, { ...baseInput, amount });
      expect(result).toMatchObject({ verdict: 'amount_exceeded', detail: 'amount_or_ceiling_unprovable' });
    }
    for (const currency of [null, '', 0]) {
      const result = evaluateAuthorityVerdict({ snapshot, record: baseRecord }, { ...baseInput, currency });
      expect(result).toMatchObject({ verdict: 'amount_exceeded', detail: 'amount_or_ceiling_unprovable' });
    }
  });

  it('accepts seven delegation edges and rejects an eighth', () => {
    const at = '2026-07-10T00:00:00Z';
    const make = (index, parent) => ({
      authority_id: `a${index}`, organization_id: 'org', status: 'active', assurance_class: 'A',
      action_scopes: ['wire.release'], max_amount_usd: 1, currency: 'USD', delegation_parent: parent,
    });
    const chain = Array.from({ length: 10 }, (_, i) => make(i, i === 9 ? null : `a${i + 1}`));
    const byId = new Map(chain.map((record) => [record.authority_id, record]));
    expect(checkDelegation(chain[2], (id) => byId.get(id), at)).toEqual({ ok: true });
    expect(checkDelegation(chain[1], (id) => byId.get(id), at)).toEqual({ ok: false, detail: 'delegation_too_deep' });
  });
});
