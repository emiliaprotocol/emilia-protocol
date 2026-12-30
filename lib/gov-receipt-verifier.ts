// SPDX-License-Identifier: Apache-2.0
//
// Government/high-assurance verifier policy.
//
// Core verification stays in packages/verify and packages/require-receipt. This
// file is the deployment posture wrapper: production pins issuer keys, disables
// inline/self-asserted keys, accepts a receipt that says for whom it is only when
// EP_RECEIPT_AUDIENCE names exactly that, and runs Trust Receipt verification in
// strict mode.

import { getGovVerifierConfig, getPinnedApproverKeys, getPinnedQuorumPolicies } from './env.js';
import { GUARD_POLICY_CONTENT } from './guard-policies.js';
import { verifyEmiliaReceipt, evaluateReceiptAssurance } from '../packages/require-receipt/index.js';
import { verifyTrustReceipt } from '../packages/verify/index.js';
import { createDefaultActionControlManifest } from '../packages/gate/action-control-manifest.js';

/**
 * @param {object} [params]
 * @param {string} [params.action]
 * @param {number} [params.maxAgeSec]
 * @param {string[]} [params.allowedOutcomes]
 * @param {boolean} [params.allowUnrecordedApproval] set only by a caller that
 *   goes on to verify the approval itself (enforceReceiptAssuranceForProduction)
 * @param {ReturnType<typeof getGovVerifierConfig>} [params.config]
 */
export function productionReceiptVerifierOptions({
  action,
  maxAgeSec = 900,
  allowedOutcomes = ['allow', 'allow_with_signoff'],
  allowUnrecordedApproval = false,
  config = getGovVerifierConfig(),
}: {
  action?: string;
  maxAgeSec?: number;
  allowedOutcomes?: string[];
  allowUnrecordedApproval?: boolean;
  config?: ReturnType<typeof getGovVerifierConfig>;
} = {}) {
  return {
    trustedKeys: config.trustedIssuerKeys,
    // One issuer key can sign for many customers. A receipt for somebody else
    // authorizes nothing here.
    audience: config.audience,
    // Production/reference endpoints never accept self-asserted issuer keys.
    // Integrity-only demos live under /api/demo/* and opt into allowInlineKey
    // locally so the trust boundary is impossible to confuse.
    allowInlineKey: false,
    action,
    maxAgeSec,
    allowedOutcomes,
    allowUnrecordedApproval,
  };
}

export function verifyReceiptForProduction(doc, opts = {}) {
  return verifyEmiliaReceipt(doc, productionReceiptVerifierOptions(opts));
}

// Which assurance tier an action_type demands. Built once, from two lists:
//   - the default EMILIA action-control manifest (payment.release=class_a,
//     deploy.production=quorum, read.status=software, …);
//   - the action types of the guard policy (vendor_bank_account_change,
//     gov.disbursement_release, policy_rollout, …). Whenever that policy asks for
//     approval of one of them, it asks a named human with an approver-held key.
// The tier follows from the name of the action. That a large amount needs a
// second person is decided where the receipt is consumed.
const DEFAULT_ACTION_CONTROLS: object = Object.freeze({
  actions: Object.freeze([
    ...createDefaultActionControlManifest().actions,
    ...GUARD_POLICY_CONTENT.class_a_actions.map((action_type) => ({ action_type, assurance_class: 'class_a' })),
  ]),
});

function controlsFor(action, manifest): any[] {
  if (!action || !Array.isArray(manifest?.actions)) return [];
  return manifest.actions.filter((entry) => entry?.action_type === action);
}

/** True when the table says what this exact action_type demands. */
export function isListedAction(action, { manifest = DEFAULT_ACTION_CONTROLS } = {}): boolean {
  return controlsFor(action, manifest).length > 0;
}

/**
 * Resolve the assurance tier an action demands. Only an action that is listed as
 * a pass-through needs no proof. One that is not listed, or none at all, demands
 * the strongest tier: nobody has said that less is enough for it, and a
 * misspelled name must not lead to a weaker one.
 *
 * @param {string} [action] canonical action_type
 * @param {object} [opts]
 * @param {object} [opts.manifest] override manifest (defaults to the built-in)
 * @returns {'software'|'class_a'|'quorum'}
 */
export function requiredAssuranceForAction(action, { manifest = DEFAULT_ACTION_CONTROLS } = {}) {
  const controls = controlsFor(action, manifest);
  if (controls.length === 0) return 'quorum';
  const guarded = controls.filter((entry) => entry?.receipt_required !== false);
  if (guarded.length === 0) return 'software';
  const rank = { software: 0, class_a: 1, quorum: 2 };
  let required: 'software' | 'class_a' | 'quorum' = 'software';
  for (const control of guarded) {
    const tier = control?.assurance_class;
    // A malformed guarded entry is a trust-policy failure, never permission to
    // downgrade. The default manifest is author-time validated; overrides fail
    // toward the strongest tier here.
    if (!(tier in rank)) return 'quorum';
    if (rank[tier] > rank[required]) required = tier;
  }
  return required;
}

/**
 * Enforce the manifest-required assurance tier for a verified receipt on a
 * production/reference demand endpoint. A Class-A/quorum tier is only PROVEN
 * when the receipt's assurance_proof verifies against pinned approver keys —
 * a self-asserted `allow_with_signoff` / `quorum` field is software-tier until
 * proven, so a software-tier receipt on a quorum action fails closed here.
 *
 * @param {object} doc EP-RECEIPT-v1 document (already signature-verified)
 * @param {object} [opts]
 * @param {string} [opts.action] canonical action_type (used to resolve the tier)
 * @param {'software'|'class_a'|'quorum'} [opts.requiredTier] explicit override
 * @param {object} [opts.approverKeys] pinned approver keys (defaults to env)
 * @param {object} [opts.manifest] action-control manifest override
 * @param {ReturnType<typeof getGovVerifierConfig>} [opts.config] verifier config override
 * @param {object} [opts.quorumPolicies] pinned quorum policies (defaults to env)
 * @param {string} [opts.rpId] relying-party id override
 * @param {string[]} [opts.allowedOrigins] allowed origins override
 * @param {object} [opts.quorumPolicy] explicit quorum policy override
 * @returns {{ ok: boolean, have: string, need: string, reason: string|null, approvers?: string[] }}
 */
export function enforceReceiptAssuranceForProduction(doc, opts: {
  action?: string;
  requiredTier?: 'software' | 'class_a' | 'quorum';
  approverKeys?: object;
  manifest?: object;
  config?: ReturnType<typeof getGovVerifierConfig>;
  quorumPolicies?: object;
  rpId?: string;
  allowedOrigins?: string[];
  quorumPolicy?: object;
} = {}) {
  const need = opts.requiredTier || requiredAssuranceForAction(opts.action, { manifest: opts.manifest });
  const config = opts.config || getGovVerifierConfig();
  return (evaluateReceiptAssurance(doc, need, {
    approverKeys: opts.approverKeys || getPinnedApproverKeys(),
    rpId: opts.rpId || config.rpId,
    allowedOrigins: opts.allowedOrigins || config.allowedOrigins,
    quorumPolicy: opts.quorumPolicy || pinnedQuorumPolicy(opts.action, opts.quorumPolicies),
  }) as any);
}

/** The quorum policy this deployment pinned for exactly this action, or null. */
export function pinnedQuorumPolicy(action, quorumPolicies: object = getPinnedQuorumPolicies()): object | null {
  return action && Object.hasOwn(quorumPolicies, action) ? quorumPolicies[action] || null : null;
}

export function assertGovVerifierReady(config = getGovVerifierConfig(), {
  action = null,
  requiredTier = 'software',
  approverKeys = getPinnedApproverKeys(),
  quorumPolicies = getPinnedQuorumPolicies(),
} = {}) {
  const errors: string[] = [];
  if (config.trustedIssuerKeys.length === 0) {
    errors.push('EP_TRUSTED_ISSUER_KEYS must pin at least one issuer key for non-demo guarded endpoints');
  }
  if (requiredTier === 'class_a' || requiredTier === 'quorum') {
    if (!approverKeys || Object.keys(approverKeys).length === 0) errors.push('EP_PINNED_APPROVER_KEYS must pin approver identities and keys');
    if (!config.rpId) errors.push('EP_WEBAUTHN_RP_ID must pin the relying-party id');
    if (!Array.isArray(config.allowedOrigins) || config.allowedOrigins.length === 0) errors.push('EP_WEBAUTHN_ALLOWED_ORIGINS must pin at least one exact origin');
  }
  if (requiredTier === 'quorum' && !pinnedQuorumPolicy(action, quorumPolicies)) {
    errors.push(`EP_QUORUM_POLICIES must pin a policy for ${action || 'the guarded action'}`);
  }
  return { ok: errors.length === 0, errors };
}

export function verifyTrustReceiptForGov(receipt, opts: {
  approverKeys?: object;
  logPublicKey?: string;
  rpId?: string | null;
  allowedOrigins?: string[];
  expectedPolicyHash?: string | null;
} = {}) {
  const {
    approverKeys,
    logPublicKey,
    rpId = getGovVerifierConfig().rpId,
    allowedOrigins = getGovVerifierConfig().allowedOrigins,
    expectedPolicyHash = getGovVerifierConfig().expectedPolicyHash,
  } = opts;
  // verifyTrustReceipt's declared options type requires approverKeys/logPublicKey
  // and only string|undefined (not null) for rpId/expectedPolicyHash; this gov
  // wrapper is deliberately more permissive (matches verifyTrustReceipt's own
  // fail-closed handling of missing/null values), so the boundary is asserted
  // here rather than tightened.
  const result = verifyTrustReceipt(receipt, {
    approverKeys: approverKeys || {},
    logPublicKey,
    strict: true,
    rpId,
    allowedOrigins,
    expectedPolicyHash,
  } as Parameters<typeof verifyTrustReceipt>[1]);
  return {
    ...result,
    gov: {
      ok: result.valid && result.strict?.enabled === true && result.strict?.valid === true,
      strict_required: true,
    },
  };
}
