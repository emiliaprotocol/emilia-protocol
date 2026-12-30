// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validateGateServiceConfig } from '../src/config.js';
import { OBSERVED_ACTION, createDurableTestState } from './helpers.js';
import { createEg1Harness } from '../../../packages/gate/index.js';

function validConfig() {
  const state = createDurableTestState();
  const harness = createEg1Harness({ action: OBSERVED_ACTION });
  return {
    connector: {
      async getRepository() {},
      async deleteRepository() {},
    },
    consumptionStore: state.consumptionStore,
    evidenceLog: state.evidenceLog,
    actionStore: state.actionStore,
    authenticateRequest: async () => ({ id: 'operator:test' }),
    authorizeAction: async () => true,
    authorizeEvidence: async () => true,
    tenantId: 'tenant:test',
    gateId: 'gate:test',
    readiness: async () => ({ ok: true }),
    trustedKeys: [harness.publicKey],
    approverKeys: harness.approverKeys,
    rpId: harness.rpId,
    allowedOrigins: harness.allowedOrigins,
  };
}

test('the audience is optional, and one that names nobody stops the service', () => {
  assert.equal(validateGateServiceConfig(validConfig()).audience, null);
  const configured = (audience) => validateGateServiceConfig({ ...validConfig(), audience }).audience;
  assert.deepEqual(configured('ep:org:acme:production'), ['ep:org:acme:production']);
  assert.deepEqual(configured(['ep:org:acme:production', 'ep:org:acme:staging']), ['ep:org:acme:production', 'ep:org:acme:staging']);
  for (const audience of ['', ' ', [], [''], ['ep:org:acme:production', null], 7, {}]) {
    assert.throws(() => configured(audience), (error) => error.reasons.includes('audience_invalid'), JSON.stringify(audience));
  }
});

test('configuration requires operator-supplied durable state and pinned trust', () => {
  assert.doesNotThrow(() => validateGateServiceConfig(validConfig()));

  const ephemeral = validConfig();
  ephemeral.consumptionStore = { ...ephemeral.consumptionStore, durable: false };
  assert.throws(
    () => validateGateServiceConfig(ephemeral),
    (error) => error.code === 'EMILIA_GATE_CONFIG_INVALID'
      && error.reasons.includes('durable_consumption_store_required'),
  );

  const weakEvidence = validConfig();
  weakEvidence.evidenceLog = { ...weakEvidence.evidenceLog, atomicAppend: false };
  assert.throws(
    () => validateGateServiceConfig(weakEvidence),
    (error) => error.reasons.includes('durable_atomic_evidence_log_required'),
  );

  const unauthenticated = validConfig();
  delete unauthenticated.authenticateRequest;
  assert.throws(
    () => validateGateServiceConfig(unauthenticated),
    (error) => error.reasons.includes('request_authenticator_required'),
  );

  const unauthorized = validConfig();
  delete unauthorized.authorizeAction;
  assert.throws(
    () => validateGateServiceConfig(unauthorized),
    (error) => error.reasons.includes('action_authorizer_required'),
  );

  const evidenceUnauthorized = validConfig();
  delete evidenceUnauthorized.authorizeEvidence;
  assert.throws(
    () => validateGateServiceConfig(evidenceUnauthorized),
    (error) => error.reasons.includes('evidence_authorizer_required'),
  );

  const unreconciled = validConfig();
  delete unreconciled.actionStore.reconcileInterrupted;
  assert.throws(
    () => validateGateServiceConfig(unreconciled),
    (error) => error.reasons.includes('durable_action_store_required'),
  );

  const nonAtomicResume = validConfig();
  delete nonAtomicResume.actionStore.transition;
  assert.throws(
    () => validateGateServiceConfig(nonAtomicResume),
    (error) => error.reasons.includes('durable_action_store_required'),
  );

  const writeOnlyEvidence = validConfig();
  delete writeOnlyEvidence.evidenceLog.history;
  assert.throws(
    () => validateGateServiceConfig(writeOnlyEvidence),
    (error) => error.reasons.includes('durable_readable_evidence_log_required'),
  );

  const unreadable = validConfig();
  delete unreadable.readiness;
  assert.throws(
    () => validateGateServiceConfig(unreadable),
    (error) => error.reasons.includes('readiness_check_required'),
  );
});

test('configuration bounds dependency readiness checks', () => {
  assert.equal(validateGateServiceConfig(validConfig()).readinessTimeoutMs, 3000);
  assert.throws(
    () => validateGateServiceConfig({ ...validConfig(), readinessTimeoutMs: 99 }),
    (error) => error.reasons.includes('readiness_timeout_ms_invalid'),
  );
});

test('configuration rejects inline receipt keys and unknown secret-bearing shortcuts', () => {
  assert.throws(
    () => validateGateServiceConfig({ ...validConfig(), allowInlineKey: true }),
    (error) => error.reasons.includes('inline_receipt_keys_forbidden'),
  );
  assert.throws(
    () => validateGateServiceConfig({ ...validConfig(), githubToken: 'do-not-accept-here' }),
    (error) => error.reasons.includes('unknown_config_key:githubToken'),
  );
});

test('a supplied verifyAssurance never relaxes the pinned human-assurance inputs', () => {
  // A verifyAssurance function used to make approverKeys, rpId and
  // allowedOrigins all optional, so a config module could substitute
  // `() => true` for human-assurance verification and the validator would
  // accept it with nothing pinned to check against. The pins are what make an
  // assurance claim checkable, so they are required either way.
  const base = () => ({ ...validConfig(), verifyAssurance: () => true });

  assert.doesNotThrow(() => validateGateServiceConfig(base()));

  const noApprovers = base();
  noApprovers.approverKeys = {};
  assert.throws(
    () => validateGateServiceConfig(noApprovers),
    (error) => error.reasons.includes('pinned_approver_keys_required'),
  );

  const noRpId = base();
  delete noRpId.rpId;
  assert.throws(
    () => validateGateServiceConfig(noRpId),
    (error) => error.reasons.includes('rp_id_invalid'),
  );

  const noOrigins = base();
  noOrigins.allowedOrigins = [];
  assert.throws(
    () => validateGateServiceConfig(noOrigins),
    (error) => error.reasons.includes('allowed_origins_invalid'),
  );
});
