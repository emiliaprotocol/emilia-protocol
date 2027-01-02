/**
 * @emilia-protocol/gate — EMILIA Gate: the Consequence Firewall.
 * @license Apache-2.0
 *
 * Deny-by-default enforcement for consequential machine actions. A guarded
 * action runs ONLY if it arrives with a receipt that is:
 *   1. valid          — Ed25519 over canonical JSON, signed by a pinned issuer;
 *   2. in-scope       — bound to the exact action the manifest guards;
 *   3. sufficiently   — meets the action's required assurance tier, and the
 *      assured           credited tier is CRYPTOGRAPHICALLY VERIFIED, not read
 *                        from self-asserted payload fields: class_a requires a
 *                        valid WebAuthn device signoff, quorum requires a valid
 *                        EP-QUORUM-v1 (distinct humans + distinct keys +
 *                        threshold + per-signer assertions);
 *   4. fresh          — within max age; and
 *   5. unused         — not a replay (one-time consumption).
 * Otherwise it is refused with a machine-readable Receipt-Required challenge
 * (HTTP 428). Every decision is appended to a tamper-evident evidence log.
 *
 * A call that the manifest does not list is refused too (HTTP 403,
 * `action_not_in_manifest`): a typo or a forgotten entry must not open the door.
 *
 * It is NOT authentication ("who are you") and NOT permissions ("are you
 * allowed here"). It is a policy-enforcement point that requires portable proof
 * a named human authorized THIS exact action before the world is mutated.
 *
 * Composes @emilia-protocol/require-receipt (manifest + verify + challenge) and
 * adds the three things a firewall needs over a bare verifier: assurance-tier
 * enforcement, replay defense, and the evidence log. Fails closed.
 */
import crypto from 'node:crypto';
import {
  verifyEmiliaReceipt,
  receiptChallenge,
  receiptRequiredHeader,
  validateActionRiskManifest,
  findActionRequirement,
  resolveActionRequirement,
  evaluateReceiptAssurance,
  validatePinnedQuorumPolicy,
  receiptAssuranceTier as receiptAssuranceTierFromProof,
  verifyApprovalBinding,
  parseReceiptCarrier,
  pinnedAudience,
  RECEIPT_REQUIRED_STATUS,
  RECEIPT_REQUIRED_HEADER,
} from '@emilia-protocol/require-receipt';
import { verifyWebAuthnSignoff, verifyQuorum } from '@emilia-protocol/verify';
import { MemoryConsumptionStore, isSecureConsumptionStore } from './store.js';
import {
  canonicalEvidenceJson,
  createAtomicEvidenceLog,
  createEvidenceLog,
  createMemoryAtomicEvidenceBackend,
} from './evidence.js';
import { DEFAULT_GATE_MANIFEST, HIGH_RISK_ACTION_PACKS, createDefaultActionRiskManifest } from './action-packs.js';
import { canonicalize as canonicalizeExecutionBinding, hashCanonical, isPlainObject } from './execution-binding.js';
import {
  besideListDigest, materialFieldsFor, uncopyableObservation, unreadableObservation, verifyExecutionBinding, wholeActionDifference,
} from './observed-action.js';
import { matchedScopeProfile } from './scope-match.js';
import { buildReliancePacket, ADMISSIBILITY_VERDICTS } from './reliance-packet.js';
import {
  claimAssuranceResultCandidate,
  validateClaimAssuranceAdmissibilityResult,
} from './claim-assurance-result.js';
import { createEg1Harness, makeGateInvoke, runEg1, EG1_DEFAULT_SELECTOR, mintDeviceSignoff, mintQuorumEvidence } from './eg1-conformance.js';
import { CF1_VERSION, CF1_CHECKS, runCf1 } from './cf1-conformance.js';
import { createKeyRegistry, asKeyRegistry } from './key-registry.js';
import { classifyRetention, buildRetentionExport } from './retention.js';
import {
  ACTION_CONTROL_MANIFEST_VERSION,
  createDefaultActionControlManifest,
  findActionControl,
  resolveActionControl,
  validateActionControlManifest,
} from './action-control-manifest.js';
import {
  createRuntimeMonitor,
  RUNTIME_MONITOR_VERSION,
  RUNTIME_MONITOR_MODES,
  RUNTIME_INVARIANTS,
} from './runtime-monitor.js';
import {
  evaluateProviderEntryGuard,
  providerEntryContext,
  requiredProviderEntryControlDomain,
  type ProviderEntryGuard,
} from './provider-entry.js';
import {
  fieldOriginProfileDigest,
  pinFieldOriginProfile,
  pinFieldOriginTrustedKeys,
  verifyFieldOriginEvidence,
  type FieldOriginVerificationContext,
} from './field-origin-evidence.js';
import {
  verifyBoundedExecutionProgram,
  type ExecutionProgramVerificationOptions,
} from './bounded-execution-program.js';
import {
  FORMAL_RUNTIME_BRIDGE_VERSION,
  FORMAL_RUNTIME_SPEC,
  FORMAL_RUNTIME_CONFIG,
  FORMAL_RUNTIME_INVARIANT_MAP,
} from './formal-runtime-map.js';
import {
  prepareProtectedActionInvocation,
  snapshotProtectedActionValue,
} from './protected-action-registry.js';
import {
  CAPABILITY_RECEIPT_VERSION,
  CAPABILITY_STATE_VERSION,
  CAPABILITY_SHARE_VERSION,
  CAPABILITY_SCOPE_PROFILE,
  CAPABILITY_CAID_SCOPE_PROFILE,
  CAPABILITY_ALLOWANCE_SCOPE_PROFILE,
  CAPABILITY_REVOCATION_MODES,
  CAPABILITY_ALLOWANCE_STATUS_TABLE,
  CAPABILITY_STATE_DDL,
  CAPABILITY_SQL,
  capabilityBaseReceiptDigest,
  capabilityActionDigest,
  verifyCapabilityScope,
  mintCapabilityReceipt,
  verifyCapabilityReceipt,
  splitCapabilitySecret,
  reconstructCapabilitySecret,
  createMemoryCapabilityStore,
  createPostgresCapabilityStore,
  isSecureCapabilityStore,
  executeWithCapability,
  executeWithThreshold,
  reconcileCapabilityOperation,
  delegateCapabilityReceipt,
} from './capability-receipt.js';
import {
  ZK_RANGE_RECEIPT_VERSION,
  ZK_RANGE_SCHEME,
  ZK_RANGE_BACKEND_PACKAGE,
  deriveZkRangeBases,
  loadBulletproofBackend,
  mintZkRangeReceipt,
  verifyZkRangeReceipt,
} from './zk-range-proof.js';
import {
  mintBreakGlassAuthorization,
  verifyBreakGlass,
  consumeBreakGlass,
  buildBreakGlassEvidence,
  runBreakGlass,
  BREAKGLASS_VERSION,
  BREAKGLASS_EVIDENCE_KIND,
} from './breakglass.js';

type Obj = Record<string, any>;

/** Shared shape for the `opts`/selector-bag argument accepted by route(), guard(),
 * requestGateInput(), run(), and runCapability(). Each field may be a literal value
 * or a `(req) => value` resolver function; see requestGateInput for resolution. */
interface GateCallOpts {
  selector?: any;
  action?: any;
  receipt?: any;
  /**
   * What is about to happen, from your own records, or a function that looks it up. It is
   * compared with what the receipt signs: by the manifest's list of fields, and where no
   * list applies, every field of it. A lookup that finds nothing is refused. Left out on
   * a gate without a list, only the action type is compared.
   */
  observedAction?: any;
  fieldOriginEvidence?: any;
  admissibilityProfile?: any;
  reliancePacket?: any;
  admissibility?: any;
  capability?: any;
  recordExecution?: boolean;
  /** Refuse an unlisted action even on a gate built with `unlistedActions: 'pass'`. */
  requireListed?: boolean;
  /** Refuse any action for which the manifest asks no receipt. */
  requireReceipt?: boolean;
  /**
   * Every field of `observedAction` has to be signed, also one that the manifest's list does not
   * name. Set it when `observedAction` is what the caller sent and your function acts on it: a
   * list says which facts must match, and cannot vouch for one that the caller added. With a
   * capability the receipt that carries it has to sign them, unless the scope names exact digests.
   */
  requireSignedFields?: boolean;
}

/** The real (loosely-typed) shape of run()/runCapability()'s settled result, used
 * at the point of use in route()/guard() — run()'s inferred return type is a large
 * union across its own branches and runCapability()'s, so plain truthiness checks
 * on it (`out.refusal || out.authorization`) can't be statically discriminated. */
type GateRunResult = {
  ok: boolean;
  status?: any;
  body?: any;
  authorization?: any;
  refusal?: any;
  execution?: any;
  packet?: any;
  result?: any;
  capability?: any;
};

export {
  MemoryConsumptionStore,
  canonicalEvidenceJson,
  createEvidenceLog,
  createAtomicEvidenceLog,
  createMemoryAtomicEvidenceBackend,
};
export {
  createProtectedActionRegistry,
  PROTECTED_ACTION_REGISTRY_VERSION,
  type ProtectedActionRegistry,
} from './protected-action-registry.js';
export {
  createDurableConsumptionStore,
  createMemoryBackend,
  isSecureConsumptionStore,
  DURABLE_CONSUMPTION_VERSION,
} from './store.js';
export { createDurableChallengeStore, challengeStorageKey, challengeBodyDigest, DURABLE_CHALLENGE_STORE_VERSION } from './challenge-store.js';
export { createKeyRegistry, asKeyRegistry } from './key-registry.js';
export { classifyRetention, buildRetentionExport, RETENTION_EXPORT_VERSION } from './retention.js';
export { DEFAULT_GATE_MANIFEST, HIGH_RISK_ACTION_PACKS, createDefaultActionRiskManifest };
export {
  ACTION_CONTROL_MANIFEST_VERSION,
  ACTION_CONTROL_SCHEMA_URL,
  ACTION_CONTROL_CONFORMANCE_LEVEL,
  ACTION_CONTROL_DEFAULTS,
  ACTION_CONTROL_EVIDENCE_PROFILES,
  ACTION_CONTROL_CONFORMANCE_CHECKS,
  toActionControl,
  createDefaultActionControlManifest,
  findActionControl,
  resolveActionControl,
  validateActionControlManifest,
} from './action-control-manifest.js';
export { EXECUTION_BINDING_VERSION, canonicalize, hashCanonical } from './execution-binding.js';
export { materialFieldsFor, verifyExecutionBinding, type ExecutionBinding } from './observed-action.js';
export { RELIANCE_PACKET_VERSION, ADMISSIBILITY_VERDICTS, buildReliancePacket } from './reliance-packet.js';
export * from './claim-assurance-result.js';
export {
  EXTERNAL_VERIFICATION_STATEMENT_VERSION,
  EXTERNAL_VERIFICATION_DOMAIN,
  externalVerificationDigest,
  signExternalVerificationStatement,
  verifyExternalVerificationStatement,
} from './reports/external-verification.js';
export {
  EG1_VERSION, EG1_CHECKS, EG1_DEFAULT_ACTION, EG1_DEFAULT_SELECTOR,
  createEg1Harness, makeGateInvoke, runEg1, mintDeviceSignoff, mintQuorumEvidence,
} from './eg1-conformance.js';
export { CF1_VERSION, CF1_CHECKS, runCf1 } from './cf1-conformance.js';
export {
  PROTECTION_PLAN_VERSION,
  PROTECTION_COVERAGE_STATES,
  PROTECTION_PRESETS,
  createProtectionPlan,
  evaluateProtectionCoverage,
  type ProtectionCoverageState,
  type ProtectionAssuranceClass,
  type ProtectionPreset,
} from './protection-plan.js';
export {
  PROTECTION_ACTIVATION_VERSION,
  PROTECTION_ACTIVATION_CLAIM_BOUNDARY,
  signProtectionActivation,
  verifyProtectionActivation,
  type ProtectionActivationExpected,
} from './protection-activation.js';
export {
  ADAPTER_MANIFEST_VERSION,
  ADAPTER_MANIFEST_CLAIM_BOUNDARY,
  signAdapterManifest,
  loadAdapterManifestRegistry,
} from './adapter-manifest.js';
export {
  STATE_DOMAIN_MIGRATION_RECEIPT_VERSION,
  STATE_DOMAIN_MIGRATION_CLAIM_BOUNDARY,
  signStateDomainMigrationReceipt,
  verifyStateDomainMigrationReceipt,
  migrateStateDomain,
} from './state-domain-migration.js';
export {
  mintBreakGlassAuthorization,
  verifyBreakGlass,
  consumeBreakGlass,
  buildBreakGlassEvidence,
  runBreakGlass,
  BREAKGLASS_VERSION,
  BREAKGLASS_EVIDENCE_KIND,
};
export { createRuntimeMonitor, RUNTIME_MONITOR_VERSION, RUNTIME_MONITOR_MODES, RUNTIME_INVARIANTS } from './runtime-monitor.js';
export * from './provider-entry.js';
export * from './execution-value.js';
export {
  FORMAL_RUNTIME_BRIDGE_VERSION,
  FORMAL_RUNTIME_SPEC,
  FORMAL_RUNTIME_CONFIG,
  FORMAL_RUNTIME_INVARIANT_MAP,
} from './formal-runtime-map.js';
export {
  CAPABILITY_RECEIPT_VERSION,
  CAPABILITY_STATE_VERSION,
  CAPABILITY_SHARE_VERSION,
  CAPABILITY_SCOPE_PROFILE,
  CAPABILITY_CAID_SCOPE_PROFILE,
  CAPABILITY_ALLOWANCE_SCOPE_PROFILE,
  CAPABILITY_REVOCATION_MODES,
  CAPABILITY_ALLOWANCE_STATUS_TABLE,
  CAPABILITY_STATE_DDL,
  CAPABILITY_SQL,
  capabilityBaseReceiptDigest,
  capabilityActionDigest,
  verifyCapabilityScope,
  mintCapabilityReceipt,
  verifyCapabilityReceipt,
  splitCapabilitySecret,
  reconstructCapabilitySecret,
  createMemoryCapabilityStore,
  createPostgresCapabilityStore,
  isSecureCapabilityStore,
  executeWithCapability,
  executeWithThreshold,
  reconcileCapabilityOperation,
  delegateCapabilityReceipt,
} from './capability-receipt.js';
export * from './authority-allocation.js';
export * from './autonomy-control-plane-profile.js';
export * from './bounded-execution-program.js';
export * from './bounded-execution-acceptance.js';
export * from './allowance.js';
export * from './bounded-execution-report.js';
export * from './admission-store.js';
export * from './admission-store-postgres.js';
export * from './gate-qualification-v2.js';
export * from './fido-ap2-bridge.js';
export * from './a2a-ap2-gate.js';
export * from './referee.js';
export * from './referee-runner.js';
export * from './loss-allocation-schedule.js';
export * from './action-risk-control-schedule.js';
export * from './provider-outcome-binding.js';
export * from './action-evidence-packet.js';
export * from './action-refusal-statement.js';
export * from './action-refusal-postgres.js';
export * from './reliance-refusal-bridge.js';
export * from './open-exposure-ledger.js';
export * from './open-exposure-ledger-postgres.js';
export * from './coverage-reconciliation-attestation.js';
export * from './coverage-reconciliation-runner.js';
export * from './cap1-coverage-composition.js';
export * from './receipt-census.js';
export * from './loss-experience-feed.js';
export {
  ZK_RANGE_RECEIPT_VERSION,
  ZK_RANGE_SCHEME,
  ZK_RANGE_BACKEND_PACKAGE,
  deriveZkRangeBases,
  loadBulletproofBackend,
  mintZkRangeReceipt,
  verifyZkRangeReceipt,
} from './zk-range-proof.js';
export {
  RECEIPT_PROGRAM_VERSION,
  RECEIPT_PROGRAM_CERTIFICATE_VERSION,
  RECEIPT_PROGRAM_SIGNATURE_ALGORITHM,
  createReceiptProgramKernel,
  verifyReceiptProgramCertificate,
} from './receipt-program.js';
export {
  TRUST_PROGRAM_VERSION,
  TRUST_STAGE_RECEIPT_VERSION,
  validateTrustProgram,
  trustProgramDigest,
  verifyTrustStageReceipt,
  createMemoryTrustProgramStore,
  createTrustProgramKernel,
} from './trust-program.js';
export {
  TRUST_PROGRAM_REVOCATION_TARGET_VERSION,
  deriveTrustProgramRevocationTargetObject,
  deriveTrustProgramRevocationTarget,
  verifyTrustProgramRevocation,
  applyTrustProgramRevocation,
} from './trust-program-revocation.js';
export {
  REMEDY_PROGRAM_VERSION,
  createRemedyMemoryStore,
  createRemedyProgramKernel,
} from './remedy-program.js';
export {
  ACTION_REMEDY_RECEIPT_VERSION,
  REMEDY_PROGRAM_RECEIPT_VERSION,
  ACTION_REMEDY_RECEIPT_DOMAIN,
  expectedRemedyProgramReceiptBindings,
  remedyProgramReceiptSigningBytes,
  issueRemedyProgramReceipt,
  signRemedyProgramReceipt,
  createRemedyProgramReceipt,
  verifyRemedyProgramReceipt,
} from './remedy-program-receipt.js';
export {
  REMEDY_PROGRAM_PG_STORE_VERSION,
  REMEDY_PROGRAM_MAX_STATE_BYTES,
  REMEDY_PROGRAM_MAX_FORWARD_SKEW_MINUTES,
  REMEDY_PROGRAM_POSTGRES_SQL,
  createRemedyProgramPostgresStore,
} from './remedy-program-postgres.js';
export {
  REMEDY_PROGRAM_EVIDENCE_VERSION,
  REMEDY_PROGRAM_EVIDENCE_DOMAIN,
  remedyProgramEvidenceDigest,
  remedyProgramEvidenceSigningBytes,
  createRemedyProgramAdapters,
} from './remedy-program-adapters.js';
export {
  REMEDY_CASE_SET_VERSION,
  createRemedyCaseSetCoordinator,
} from './remedy-case-set.js';
export {
  REMEDY_CASE_SET_PG_STORE_VERSION,
  REMEDY_CASE_SET_TABLE,
  REMEDY_CASE_SET_EVENT_TABLE,
  REMEDY_CASE_SET_MAX_STATE_BYTES,
  REMEDY_CASE_SET_MAX_MANIFEST_BYTES,
  REMEDY_CASE_SET_MAX_FORWARD_SKEW_MINUTES,
  REMEDY_CASE_SET_POSTGRES_DDL,
  REMEDY_CASE_SET_POSTGRES_SQL,
  createRemedyCaseSetPostgresStore,
} from './remedy-case-set-postgres.js';
export {
  PROPOSAL_TO_EFFECT_VERSION,
  proposalToEffectConsumptionNonce,
  createProposalToEffect,
} from './proposal-to-effect.js';
export {
  PROPOSAL_TO_EFFECT_STATUS_HEAD_STORE_VERSION,
  PROPOSAL_TO_EFFECT_STATUS_HEAD_TABLE,
  PROPOSAL_TO_EFFECT_STATUS_HEAD_SQL,
  createProposalToEffectStatusVerifier,
  createPostgresProposalToEffectStatusHeadStore,
} from './proposal-to-effect-status.js';
export type {
  PostgresProposalToEffectStatusHeadStoreOptions,
  ProposalToEffectStatusHeadAcceptance,
  ProposalToEffectStatusHeadAcceptanceInput,
  ProposalToEffectStatusHeadPgClient,
  ProposalToEffectStatusHeadPgPool,
  ProposalToEffectStatusHeadStore,
} from './proposal-to-effect-status.js';
export {
  PROPOSAL_TO_EFFECT_POSTGRES_DDL,
  PROPOSAL_TO_EFFECT_POSTGRES_SQL,
  proposalToEffectAttemptDigest,
  createProposalToEffectPostgresStore,
} from './proposal-to-effect-postgres.js';
export {
  AEB_PG_CONSUMPTION_STORE_VERSION,
  AEB_CONSUMPTION_OPERATION_TABLE,
  AEB_CONSUMPTION_REPLAY_TABLE,
  AEB_CONSUMPTION_DDL,
  AEB_CONSUMPTION_SQL,
  createPostgresAebDurableConsumptionStore,
} from './aeb-consumption-store.js';
export * from './consequence-actuator.js';
export * from './discovery-permit-resolver.js';
export * from './field-origin-evidence.js';
export * from './recovery-admission.js';
export * from './recovery-admission-postgres.js';
export * from './recovery-admission-remedy.js';
export * from './claim-assurance.js';
export const ASSURANCE_TIERS = ['software', 'class_a', 'quorum'];
// No prototype: a level named like a built-in object member has no rank.
const TIER_RANK: Record<string, number> = Object.assign(Object.create(null), { software: 0, class_a: 1, quorum: 2 });
const CAPABILITY_FAILURE_STATUS = 409;
/** The refusal when a record was edited in place after it had been compared. Nothing was used up. */
const OBSERVED_ACTION_CHANGED = 'observed_action_changed';
/** What a gate may do with a call that no manifest entry covers. */
const UNLISTED_ACTION_MODES: readonly unknown[] = ['refuse', 'pass'];
/**
 * Not 428: that status asks for a receipt, and no receipt lifts these refusals.
 * It also lets an operator tell a gate that guards an action from a gate that
 * does not know it.
 */
const NO_RECEIPT_OPENS_STATUS = 403;
/** The refusals that no receipt lifts, and what has to happen instead. */
const NO_RECEIPT_OPENS: Record<string, { title: string; how: string }> = {
  action_not_in_manifest: {
    title: 'action not listed',
    how: 'No receipt can open this call: the gate manifest has no entry for it. The operator must list the '
      + 'action, with receipt_required: false if it is harmless, and the selector must name it: by its tool, by '
      + 'its method and path, by its id or by its action type.',
  },
  action_not_named: {
    title: 'action not named',
    how: 'No receipt can open this call: this gate has no manifest, and the selector does not say which action a '
      + 'receipt must be for. The operator must give the selector an action_type, or the gate a manifest.',
  },
  action_not_guarded: {
    title: 'action not guarded',
    how: 'No receipt can open this call: the caller accepts only an action that needs a receipt, and the gate '
      + 'manifest asks none for this one. The operator must guard the action in the manifest.',
  },
};

/** A selector that is not a plain set of fields names no action. */
function selectorFields(selector: unknown): Obj {
  return selector !== null && typeof selector === 'object' && !Array.isArray(selector) ? selector as Obj : {};
}

/**
 * The level a selector asks for on a gate without a manifest. Both spellings of
 * the setting count, as they do in `@emilia-protocol/require-receipt`. Two that
 * differ come back as one name that no level has, so the call is refused.
 */
function selectorAssuranceClass(selector: Obj): unknown {
  const given = [...new Set([selector.assurance_class, selector.assuranceClass].filter((value) => value !== undefined))];
  return given.length > 1 ? `conflict: ${given.map(String).join(', ')}` : given.length === 1 ? given[0] : 'software';
}

/** The selector fields that name an action or its address. */
const NAMING_FIELDS = ['id', 'action_type', 'action', 'protocol', 'tool', 'method', 'path'];
/** Selector fields that carry a setting or evidence and say nothing about the action. */
const SELECTOR_SETTINGS = ['assurance_class', 'assuranceClass', 'manifestUrl', 'admissibilityProfile', 'admissibility', 'reliancePacket'];

/**
 * Does the selector say which action is called? `protocol` and `method` alone do
 * not, and neither does a field without a value: `{ protocol: 'mcp', tool: undefined }`
 * comes from a dispatcher that does not know what it is about to run. A name is
 * text: `{ tool: ['wire'] }` matches no entry, while `handlers[tool]` still finds
 * the listed tool.
 */
function selectorNamesAction(selector: Obj): boolean {
  if (NAMING_FIELDS.some((field) => typeof (selector[field] ?? '') !== 'string')) return false;
  return Object.entries(selector).some(([field, value]) => field !== 'protocol' && field !== 'method'
    && !SELECTOR_SETTINGS.includes(field) && typeof value === 'string' && value.trim() !== '');
}

/**
 * Does the selector name the entry it was resolved to, and not only share a
 * protocol or a method with it? Every field it carries fits the entry already.
 * An entry is named by its id, its action type or its tool, or by everything its
 * `match` asks for apart from the protocol. A path without its method is not
 * enough: under another method it is another action.
 */
function selectorNamesEntry(entry: Obj, selector: Obj): boolean {
  const given = (field: string) => Object.hasOwn(selector, field) && typeof selector[field] === 'string';
  return ['id', 'action_type', 'action', 'tool'].some(given)
    || Object.keys(selectorFields(entry.match)).every((field) => field === 'protocol' || given(field));
}

/**
 * Does the selector name an action that the manifest lists, be it only in part? An
 * entry is named by its id, its action type, its tool or its path, or by a `match`
 * that the selector meets in full. A shared `protocol` or `method` names nothing,
 * so `{ protocol: 'mcp', tool: 'unknown' }` is an unlisted tool and not a
 * contradiction. A path under another method is another action.
 */
function selectorNamesListedAction(manifest: Obj, selector: Obj): boolean {
  const actions: Obj[] = Array.isArray(manifest.actions) ? manifest.actions : [];
  return actions.some((entry) => {
    const match = selectorFields(entry?.match);
    const matchFields = Object.keys(match);
    const same = (field: string, owner: Obj, ownerField = field) => Object.hasOwn(selector, field)
      && Object.hasOwn(owner, ownerField) && selector[field] === owner[ownerField];
    const otherMethod = typeof selector.method === 'string' && typeof match.method === 'string'
      && selector.method.toUpperCase() !== match.method.toUpperCase();
    return same('id', entry) || same('action_type', entry) || same('action', entry, 'action_type')
      || same('tool', match) || (same('path', match) && !otherMethod)
      || (matchFields.length > 0 && matchFields.every((field) => same(field, match)));
  });
}

/**
 * A short copy of a value that every evidence log can hold.
 *
 * Callers write parts of a record: the id of a receipt, the name of a tool. Half a character, a
 * number that is not whole, a megabyte of text or a deep nesting cannot be recorded, and a caller
 * could use one to keep a refusal out of the log. Here it becomes text or is cut, so the record
 * says at least that somebody tried.
 */
function shortCopy(value: any, left = { parts: 100, characters: 4000 }, depth = 0): any {
  left.parts -= 1;
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isSafeInteger(value) && !Object.is(value, -0) ? value : String(value);
  if (typeof value === 'string') {
    // Cut first: a cut can halve a character.
    const text = value.slice(0, Math.max(0, Math.min(500, left.characters))).replace(/\p{Surrogate}/gu, '\uFFFD');
    left.characters -= text.length;
    return text.length < value.length ? `${text}[cut, ${value.length} characters]` : text;
  }
  const names = isPlainObject(value) ? Object.keys(value).filter((name) => value[name] !== undefined) : null;
  if (!names && !Array.isArray(value)) return `[${typeof value}]`;
  const size = names ? names.length : value.length;
  if (size > 0 && depth >= 6) return '[cut, nested deeper]';
  const kept: any[] = [];
  for (let i = 0; i < size && left.parts > 0; i += 1) {
    kept.push(names
      ? [shortCopy(names[i], left, depth), shortCopy(value[names[i]], left, depth + 1)]
      : shortCopy(value[i], left, depth + 1));
  }
  if (kept.length < size) kept.push(names ? ['[cut]', `${size - kept.length} more`] : `[cut, ${size - kept.length} more]`);
  return names ? Object.fromEntries(kept) : kept;
}

/** A record of which every member is a short copy. Its own names come from Gate, never from a caller. */
function shortRecord(entry: Obj): Obj {
  return Object.fromEntries(Object.entries(entry).filter(([, value]) => value !== undefined).map(([name, value]) => {
    try { return [name, shortCopy(value)]; } catch { return [name, '[unreadable]']; }
  }));
}

/**
 * Whether a caller passed an observation. `undefined` and `null` count: a lookup that found
 * nothing is not the same as no observation at all. So does a member that the input has
 * from its class or prototype, because its value is read like any other.
 */
function passesObservation(input: Obj, member = 'observedAction'): boolean {
  return member in Object(input);
}

/** A refusal for a person to read: its code and, where there is more to say, which field it is about. */
function refusalInWords(refusal: Obj): string {
  return typeof refusal?.detail === 'string' ? `${refusal.reason}: ${refusal.detail}` : String(refusal?.reason);
}

/** The answer for a call that no receipt opens. It must not send anybody to fetch one. */
function refusalWithoutRemedy(action: string | null, reason: string): ReturnType<typeof receiptChallenge> {
  const { title, how } = NO_RECEIPT_OPENS[reason]!;
  const challenge = receiptChallenge(action, reason, { status: NO_RECEIPT_OPENS_STATUS });
  return {
    ...challenge,
    type: `https://emiliaprotocol.ai/errors/${reason}`,
    title: `EMILIA Gate: ${title}`,
    required: { ...challenge.required, how },
  };
}

function gateOutcomeError(cause: any, {
  outcome,
  reason,
  authorization,
  execution,
  result = null,
  providerEntryEvidence = undefined,
}: any): any {
  const error: any = new Error(cause?.message ?? `EMILIA Gate terminal outcome: ${reason}`, { cause });
  error.code = 'EMILIA_GATE_TERMINAL_OUTCOME';
  let authorizationEvidence = null;
  let executionEvidence = null;
  let resultSnapshot = null;
  let providerEntryEvidenceSnapshot: any = undefined;
  try { authorizationEvidence = structuredClone(authorization?.evidence ?? null); } catch { /* unavailable */ }
  try { executionEvidence = structuredClone(execution ?? null); } catch { /* unavailable */ }
  try { resultSnapshot = structuredClone(result); } catch { /* unavailable */ }
  if (providerEntryEvidence !== undefined) {
    try { providerEntryEvidenceSnapshot = structuredClone(providerEntryEvidence); } catch { /* unavailable */ }
  }
  Object.defineProperty(error, 'emiliaGateOutcome', {
    value: Object.freeze({
      outcome,
      reason,
      authorizationEvidence,
      execution: executionEvidence,
      result: resultSnapshot,
      ...(providerEntryEvidence !== undefined
        ? { provider_entry_evidence: providerEntryEvidenceSnapshot }
        : {}),
    }),
    enumerable: false,
    configurable: false,
    writable: false,
  });
  return error;
}

function safeCanonicalHash(value) {
  try { return hashCanonical(value); } catch { return null; }
}

/**
 * One-time consumption keys are canonically tenant-scoped: the store key is
 * canonicalize([tenant_id, receipt_id]) — the same composite-key
 * canonicalization the consequence actuator uses for its (tenant, nonce)
 * reservation key. Receipt ids are issuer-unique and the signed tenant is
 * pinned upstream (verifyBusinessAuthorization) when a business requirement is
 * configured, so today this changes no verdict for correct callers; it makes a
 * future shared-store or non-unique-receipt-id regression collide per tenant
 * instead of enabling cross-tenant replay. A receipt without an unambiguous
 * signed tenant is keyed under the JSON-null tenant component — still a closed
 * keyspace, and never able to collide with a named tenant's keys (canonicalize
 * JSON-escapes both components, so no crafted receipt_id can forge the
 * composite of another tenant).
 *
 * MIGRATION NOTE: stores written by pre-composite gates hold bare receipt_id
 * keys, which the composite keyspace does not consult. On upgrade, a receipt
 * consumed under the old key format and still inside the gate's maxAgeSec
 * window could be accepted once more; deployments that cannot tolerate that
 * bounded window should drain in-flight receipts (or refuse for one maxAgeSec
 * interval) when rolling this out. Fresh stores are unaffected.
 */
function consumptionScopeKey(tenantId, receiptId) {
  return canonicalizeExecutionBinding([nonEmptyString(tenantId) ? tenantId : null, receiptId]);
}

/** Store key for a signed approval. Three members, so it never equals a receipt key. */
function approvalConsumptionKey(approvalId: string) {
  return canonicalizeExecutionBinding([null, 'approval', approvalId]);
}

/**
 * Capability spending is intentionally bound to the executor's observed
 * monetary action, not to a presenter-selected amount. The default action
 * packs use `amount_usd`; integrations that use the generic `amount` field
 * are supported as well. A missing or mismatched amount/currency fails closed
 * before the capability store is touched.
 */
function verifyCapabilityActionBinding({ capability, observedAction }: { capability?: any; observedAction?: any } = {}) {
  if (capability === null || capability === undefined) return { ok: true, required: false };
  const action = capability?.action;
  if (!action || typeof action !== 'object' || Array.isArray(action)
      || !Number.isSafeInteger(action.amount) || action.amount <= 0
      || typeof action.currency !== 'string' || action.currency.length === 0) {
    return { ok: false, reason: 'capability_action_invalid', required: true };
  }
  const observedAmount = Number.isSafeInteger(observedAction?.amount)
    ? observedAction.amount
    : observedAction?.amount_usd;
  const observedCurrency = observedAction?.currency;
  if (observedAmount !== action.amount || observedCurrency !== action.currency) {
    return {
      ok: false,
      reason: 'capability_action_binding_failed',
      required: true,
      capability_amount: action.amount,
      capability_currency: action.currency,
      observed_amount: observedAmount ?? null,
      observed_currency: observedCurrency ?? null,
    };
  }
  return {
    ok: true,
    required: true,
    amount: action.amount,
    currency: action.currency,
  };
}

function capabilitySummary(capability, operationId = null) {
  return {
    capability_id: capability?.capabilityReceipt?.capability?.id ?? null,
    operation_id: operationId ?? capability?.operationId ?? null,
    amount: capability?.action?.amount ?? null,
    currency: capability?.action?.currency ?? null,
  };
}

/**
 * Re-check the material execution fields at the proof-recording boundary.
 * Authorization-time binding proves what was observed before the effect; this
 * second check proves the execution record carries the same observation. A
 * reliance packet must not be able to reuse an earlier green binding after the
 * executor reports different system-of-record values.
 */
function bindExecutionProof({ authorization, observedAction, binding }) {
  if (!binding?.required) return binding;
  // Compare as at authorization time: the listed fields, or the whole observation
  // where no list applied, or both.
  const wholeObservation = binding.field_source === 'observed_action';
  const listAndObservation = binding.field_source === 'list_and_observed_action';
  const requirement = wholeObservation ? null : authorization?.requirement || {
    execution_binding: { required_fields: binding.required_fields || [] },
  };
  // Only the observation is read again. What the receipt signs was compared with it then.
  const replay = verifyExecutionBinding({ requirement, observedAction, requireSignedFields: listAndObservation });
  // And what was compared beside the list has to read as it did.
  const beside: PropertyKey[] = binding.beside_list_fields ?? [];
  const besideMatches = beside.length === 0 || (typeof binding.beside_list_hash === 'string'
    && besideListDigest(observedAction, beside) === binding.beside_list_hash);
  const matchesAuthorization = replay.missing_observed_fields?.length === 0
    && typeof binding.observed_hash === 'string'
    && replay.observed_hash === binding.observed_hash
    && besideMatches;
  const lacking = (fields: PropertyKey[]) => fields.filter((field) => !Object.hasOwn(observedAction ?? {}, field));
  return {
    ...binding,
    execution_observed_hash: replay.observed_hash,
    execution_mismatched_fields: replay.mismatched_fields || [],
    execution_missing_observed_fields: wholeObservation
      ? lacking(binding.required_fields)
      : [...new Set([...(replay.missing_observed_fields || []), ...lacking(listAndObservation ? binding.required_fields : beside)])],
    execution_binding_match: matchesAuthorization,
    ok: binding.ok === true && matchesAuthorization,
  };
}

/**
 * Structurally compare a PRE-COMPUTED admissibility block with a profile pin.
 * This helper does NOT authenticate the block or establish evaluator provenance.
 * An execution gate must first verify a signature over the packet or recompute
 * the verdict from trusted evidence. createGate enforces that boundary through
 * its verifyAdmissibilityPacket callback whenever a profile is pinned.
 *
 * @param {{id?:string, profile_hash:string}} pinned  the profile the relying party requires
 * @param {object|null} presented  a reliance packet, or its `.admissibility` block,
 *   as produced by buildReliancePacket / the relying party's evaluator
 * @returns {{ok:boolean, reason:string|null, pinned_hash:string|null, presented_hash:string|null, verdict:string|null}}
 *   ok:true ONLY when the presented profile_hash equals the pinned hash AND the
 *   verdict is exactly 'admissible'. Every other case fails closed with a distinct reason.
 */
export function verifyAdmissibilityAgainstPinnedProfile(pinned, presented) {
  const pinnedId = pinned && typeof pinned.id === 'string' && pinned.id.length > 0
    ? pinned.id
    : null;
  const pinnedHash = pinned && typeof pinned.profile_hash === 'string' ? pinned.profile_hash : null;
  // A pin with no hash is a misconfiguration: refuse, do not silently pass.
  if (!pinnedHash) {
    return { ok: false, reason: 'pinned_profile_missing_hash', pinned_hash: null, presented_hash: null, verdict: null };
  }
  // Accept either a full reliance packet (has .admissibility) or the block itself.
  const adm = presented && typeof presented === 'object'
    ? (presented.admissibility !== undefined ? presented.admissibility : presented)
    : null;
  if (!adm || typeof adm !== 'object') {
    return { ok: false, reason: 'admissibility_profile_pinned_but_absent', pinned_hash: pinnedHash, presented_hash: null, verdict: null };
  }
  const presentedHash = typeof adm.profile_hash === 'string' ? adm.profile_hash : null;
  const verdict = typeof adm.verdict === 'string' ? adm.verdict : null;
  const presentedId = adm.admissibility_profile
    && typeof adm.admissibility_profile === 'object'
    && typeof adm.admissibility_profile.id === 'string'
    ? adm.admissibility_profile.id
    : null;
  // Constant-work equality is unnecessary (hashes are public), but the mismatch
  // MUST be a distinct, named refusal: a presented verdict for a DIFFERENT bar is
  // not evidence about the pinned bar.
  if (presentedHash === null || presentedHash !== pinnedHash) {
    return { ok: false, reason: 'profile_hash_mismatch', pinned_hash: pinnedHash, presented_hash: presentedHash, verdict };
  }
  // The digest is the content commitment, while the identifier selects the
  // relying-party profile namespace. When the deployment pins both, a trusted
  // evaluator must return both. A correct digest under a different identifier
  // is not allowed to relabel the configured bar.
  if (pinnedId !== null && presentedId !== pinnedId) {
    return { ok: false, reason: 'profile_id_mismatch', pinned_hash: pinnedHash, presented_hash: presentedHash, verdict };
  }
  // Verdict must be recognized AND exactly 'admissible'. Any other closed-set
  // member (missing_evidence/stale/conflicted/unverifiable), an unrecognized
  // string, or a missing verdict fails closed and names the verdict it saw.
  if (verdict === null || !ADMISSIBILITY_VERDICTS.includes(verdict)) {
    return { ok: false, reason: 'admissibility_verdict_unrecognized', pinned_hash: pinnedHash, presented_hash: presentedHash, verdict };
  }
  if (verdict !== 'admissible') {
    return { ok: false, reason: `admissibility_not_admissible:${verdict}`, pinned_hash: pinnedHash, presented_hash: presentedHash, verdict };
  }
  return { ok: true, reason: null, pinned_hash: pinnedHash, presented_hash: presentedHash, verdict };
}

/**
 * A request may repeat the configured admissibility pin for transport
 * convenience, but it may never replace it. Both the content hash and the
 * profile identifier are part of the relying party's selection.
 */
function sameAdmissibilityProfilePin(required, presented) {
  if (!required || !presented || typeof required !== 'object' || typeof presented !== 'object') {
    return false;
  }
  if (typeof required.profile_hash !== 'string'
      || typeof presented.profile_hash !== 'string'
      || required.profile_hash !== presented.profile_hash) {
    return false;
  }
  return typeof required.id !== 'string' || required.id.length === 0
    ? true
    : presented.id === required.id;
}

/**
 * Deployment configuration is an authority input. Snapshot it as strict JSON,
 * validate the closed pin shape, and freeze it before any request can observe
 * the gate. A caller retaining and mutating its original object must not be able
 * to retarget an already-created gate.
 */
function pinRequiredAdmissibilityProfile(value: unknown): Readonly<{ id: string; profile_hash: string }> | null {
  if (value === null || value === undefined) return null;
  let clone: unknown;
  try {
    clone = JSON.parse(canonicalizeExecutionBinding(value));
  } catch {
    throw new TypeError('EMILIA Gate: requiredAdmissibilityProfile must be strict canonical JSON');
  }
  if (!clone || typeof clone !== 'object' || Array.isArray(clone)) {
    throw new TypeError('EMILIA Gate: requiredAdmissibilityProfile must be an object');
  }
  const pin = clone as Record<string, unknown>;
  const keys = Object.keys(pin).sort();
  if (keys.length !== 2 || keys[0] !== 'id' || keys[1] !== 'profile_hash') {
    throw new TypeError('EMILIA Gate: requiredAdmissibilityProfile must contain exactly id and profile_hash');
  }
  if (typeof pin.id !== 'string'
      || pin.id.length < 1
      || pin.id.length > 128
      || !/^[A-Za-z0-9][A-Za-z0-9._:/-]*$/.test(pin.id)) {
    throw new TypeError('EMILIA Gate: requiredAdmissibilityProfile.id must match the Claim Assurance identifier grammar and be at most 128 characters');
  }
  if (typeof pin.profile_hash !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(pin.profile_hash)) {
    throw new TypeError('EMILIA Gate: requiredAdmissibilityProfile.profile_hash must be a sha256 digest');
  }
  return Object.freeze({ id: pin.id, profile_hash: pin.profile_hash });
}

/**
 * The assurance tier a receipt has CRYPTOGRAPHICALLY EARNED.
 *
 * SECURITY: the credited tier is NEVER inferred from self-asserted payload
 * fields. A bare `quorum:{signers,threshold}` block or an `outcome:
 * 'allow_with_signoff'` string with no verifiable signature earns only
 * `software` — it will be refused `assurance_too_low` by any guard that needs
 * more. Fail-closed by construction.
 *
 * Two independent cryptographic proof shapes are accepted; a receipt earns the
 * HIGHEST tier any of them proves:
 *
 *  (a) Pinned assurance proof (`payload.assurance_proof`, EP-ASSURANCE-PROOF-v1):
 *      per-signer signatures verified against PINNED approver keys (opts.approverKeys)
 *      or a caller-supplied verifier (opts.verifyAssurance). This is the primary,
 *      strongest model — the verifier never trusts a key that travels inside the
 *      receipt. Delegated to require-receipt's receiptAssuranceTierFromProof.
 *
 *  (b) Embedded evidence (DoD audit fix): a full EP-QUORUM-v1
 *      document (payload.quorum) whose per-signer WebAuthn assertions verify via
 *      verifyQuorum (distinct humans + distinct keys + threshold + action-binding
 *      + window) earns `quorum`; a WebAuthn device signoff (payload.signoff =
 *      {context, webauthn}) that verifies against the approver's own key via
 *      verifyWebAuthnSignoff earns `class_a`. Quorum additionally requires an
 *      out-of-band organizational policy and identity-bound approver directory.
 *
 *      TRUST-LAUNDERING GUARD: an approver key carried INSIDE the receipt proves
 *      only that whoever minted the receipt also holds that key — it is NOT proof
 *      the relying party trusts that human. Crediting an elevated tier off such a
 *      key would collapse VERIFIED into ACCEPTED (any party can mint a fresh
 *      keypair, self-sign a signoff, and embed both). So path (b) elevates the
 *      tier ONLY when either: (i) the caller explicitly opts in with
 *      `allowEmbeddedApproverKeys:true` for a single Class-A integrity demo
 *      (DEFAULT OFF); or (ii) the embedded approver key that would earn the
 *      credit is present in the relying party's PINNED approver key set
 *      (opts.approverKeys). With no pin and no opt-in, path (b) may still VERIFY
 *      the signoff/quorum, but it does NOT elevate above `software`. Fail-closed.
 *
 * @param {object} doc  the EP-RECEIPT-v1 document
 * @param {object} [opts]
 * @param {object} [opts.approverKeys] pinned approver keys for path (a) and the
 *   path-(b) fallback: a receipt-embedded approver key elevates the tier only if
 *   it is one of these pinned keys (unless allowEmbeddedApproverKeys is set)
 * @param {boolean} [opts.allowEmbeddedApproverKeys=false] explicit opt-in where
 *   one unpinned embedded key may earn Class-A integrity. It never earns quorum.
 * @param {object} [opts.quorumPolicy] relying-party-pinned organizational rule
 * @param {function|null} [opts.verifyAssurance] custom assurance verifier for path (a)
 * @param {string|null} [opts.rpId]  bind embedded device assertions to this WebAuthn RP id (path b)
 * @param {string[]} [opts.allowedOrigins] exact WebAuthn origins accepted for embedded-evidence verification (path b)
 * @param {object} [opts.quorum_policy] legacy snake_case alias for opts.quorumPolicy
 * @param {boolean} [opts.detail] return a {tier, quorum, signoff} object instead of the string
 * @returns {'software'|'class_a'|'quorum'|object} the highest tier proven
 */
interface AssuranceQuorumDetail {
  valid: boolean;
  checks: Obj;
  policy_pinned: boolean;
  embedded_keys_trusted: boolean;
  approvers: string[];
  roles: { subject: string | null; role: string | null }[];
  refusal: string | null;
}
interface AssuranceSignoffDetail {
  valid: boolean;
  checks: Obj;
  embedded_key_trusted: boolean;
  approver: string | null;
  refusal: string | null;
}
interface AssuranceTierDetail {
  tier: string;
  quorum: AssuranceQuorumDetail | null;
  signoff: AssuranceSignoffDetail | null;
  /** Earliest signed expiry among the embedded approvals that earned `tier`. */
  approval_expires_at_ms: number | null;
  /** Digests of the signed approvals that earned `tier`; each is one-time. */
  approval_ids: string[];
}
interface ReceiptAssuranceOpts {
  approverKeys?: Obj;
  allowEmbeddedApproverKeys?: boolean;
  quorumPolicy?: Obj | null;
  quorum_policy?: Obj | null;
  verifyAssurance?: ((...args: any[]) => any) | null;
  rpId?: string | null;
  allowedOrigins?: readonly string[];
  now?: () => number;
  observedAction?: Obj | null;
  requiredFields?: readonly string[];
  detail?: boolean;
}
export function receiptAssuranceTier(doc: any, opts: ReceiptAssuranceOpts = {}) {
  const detail: AssuranceTierDetail = {
    tier: 'software', quorum: null, signoff: null, approval_expires_at_ms: null, approval_ids: [],
  };

  // --- Path (a): pinned assurance proof / caller-supplied verifier. ---
  // Never inferred from receipt fields without a pinned key or explicit verifier.
  let proofTier = 'software';
  try {
    proofTier = receiptAssuranceTierFromProof(doc, opts) || 'software';
  } catch { proofTier = 'software'; }
  if ((TIER_RANK[proofTier] ?? 0) > (TIER_RANK[detail.tier] ?? 0)) detail.tier = proofTier;

  // --- Path (b): self-contained embedded per-signer evidence (DoD audit fix). ---
  const p = doc?.payload || {};
  const verifyOpts = {
    // With relying-party pins present this is an authoritative check and the
    // verifier must refuse if the pins ever go missing mid-refactor. Without
    // pins the tier evaluator runs its documented offline-integrity posture
    // (pin-less tier diagnostics; class_a+ requirements are separately fenced
    // by the assurance_context_unpinned refusal in check()).
    ...(opts.rpId && Array.isArray(opts.allowedOrigins) && opts.allowedOrigins.length > 0
      ? { mode: 'relying-party' } : {}),
    ...(opts.rpId ? { rpId: opts.rpId } : {}),
    ...(Array.isArray(opts.allowedOrigins) ? { allowedOrigins: opts.allowedOrigins } : {}),
  };
  // The relying party's PINNED approver public keys (base64url SPKI-DER strings).
  // An embedded approver key elevates the tier only if it is in this set, unless
  // the caller explicitly opts into the self-contained mode.
  const allowEmbedded = opts.allowEmbeddedApproverKeys === true;
  // A verified assertion proves a person signed SOME context. It earns a tier
  // only when that context says approved, is inside its own signed window, and
  // commits to the exact action this receipt authorizes.
  const bindApproval = (context, allowSourceAction) => verifyApprovalBinding(context, p.claim, {
    ...(opts.now ? { now: opts.now } : {}),
    observedAction: opts.observedAction ?? undefined,
    requiredFields: opts.requiredFields,
    allowSourceAction,
  });
  const keyIsTrusted = (k, approver) => allowEmbedded
    || Boolean(findPinnedApproverKey(opts.approverKeys, k, approver));

  // quorum: a real, self-contained EP-QUORUM-v1 evidence document. Accept it
  // under payload.quorum or payload.claim.quorum. It only counts if it is a full
  // quorum document (policy + members with WebAuthn signoffs) AND verifyQuorum
  // returns valid. A bare {signers,threshold} block has no members to verify and
  // therefore CANNOT be credited quorum. The cryptographic verification runs
  // regardless (so `detail.quorum` reports validity), but the tier elevates only
  // when every member's embedded approver key is pinned (or the caller opted in).
  const q = p.quorum || p.claim?.quorum;
  if (detail.tier !== 'quorum' && isQuorumEvidence(q)) {
    const policy = validatePinnedQuorumPolicy((opts.quorumPolicy || opts.quorum_policy) as Obj);
    const trustedMembers = Array.isArray(q.members) ? q.members.map((member) => {
      const entry = findPinnedApproverKey(
        opts.approverKeys,
        member?.approver_public_key,
        member?.signoff?.context?.approver,
      );
      return entry ? { ...member, approver_public_key: entry.public_key } : null;
    }) : [];
    const membersTrusted = trustedMembers.length > 0 && trustedMembers.every(Boolean);
    const qr: { valid: boolean; checks: Obj; reason?: string } = policy.ok && membersTrusted
      ? verifyQuorum({ ...q, policy: policy.policy, members: trustedMembers }, verifyOpts)
      : { valid: false, checks: {} };
    // Every member must have approved THIS action, now. verifyQuorum proves the
    // members agree with each other, not that they agreed to this receipt.
    const memberBindings = trustedMembers.map((member) => bindApproval(member?.signoff?.context, false));
    const unboundMember = memberBindings.find((binding) => !binding.ok);
    const membersBound = memberBindings.length > 0 && !unboundMember;
    detail.quorum = {
      valid: qr.valid && membersBound,
      checks: qr.checks,
      policy_pinned: policy.ok,
      embedded_keys_trusted: membersTrusted,
      approvers: qr.valid
        ? trustedMembers.map((member) => member?.signoff?.context?.approver).filter(nonEmptyString)
        : [],
      roles: qr.valid
        ? trustedMembers.map((member) => ({
          subject: member?.signoff?.context?.approver ?? null,
          role: member?.role ?? null,
        }))
        : [],
      refusal: !policy.ok ? policy.reason
        : (!membersTrusted ? 'quorum_member_key_unpinned' : (unboundMember?.reason ?? qr.reason ?? null)),
    };
    if (qr.valid && policy.ok && membersTrusted && membersBound) {
      detail.tier = 'quorum';
      detail.approval_expires_at_ms = Math.min(
        ...memberBindings.map((binding) => (binding.ok ? binding.expiresAtMs : 0)),
      );
      detail.approval_ids = memberBindings.flatMap((binding) => (binding.ok ? [binding.approvalId] : []));
    }
  }

  // class_a: a verifiable WebAuthn device signoff. The signoff evidence is
  // {context, webauthn}; the approver key travels with it (signoff.approver_public_key)
  // or alongside it (payload.approver_public_key). That key elevates the tier only
  // when it is pinned by the relying party (or the caller opted into embedded keys).
  if ((TIER_RANK[detail.tier] ?? 0) < TIER_RANK.class_a) {
    const so = p.signoff || p.claim?.signoff;
    if (isSignoffEvidence(so)) {
      // The key id is presenter input: only a named entry the relying party
      // itself put into its directory counts, never an inherited member.
      const keyId = p.approver_key_id || p.claim?.approver_key_id;
      const pinnedById = typeof keyId === 'string' && keyId.trim() !== '' && opts.approverKeys
        && typeof opts.approverKeys === 'object' && !Array.isArray(opts.approverKeys)
        && Object.hasOwn(opts.approverKeys, keyId)
        ? opts.approverKeys[keyId]
        : null;
      const key = pinnedById?.public_key
        || so.approver_public_key || p.approver_public_key || p.claim?.approver_public_key;
      if (key) {
        const sr = verifyWebAuthnSignoff(so, key, verifyOpts);
        const binding = bindApproval(so.context, true);
        const trusted = (pinnedById?.key_class === 'A'
          && pinnedById?.approver_id === so?.context?.approver)
          || keyIsTrusted(key, so?.context?.approver);
        detail.signoff = {
          valid: sr.valid && binding.ok,
          checks: sr.checks,
          embedded_key_trusted: trusted,
          approver: so?.context?.approver ?? null,
          refusal: binding.reason,
        };
        if (sr.valid && binding.ok && trusted
            && (TIER_RANK[detail.tier] ?? 0) < TIER_RANK.class_a) {
          detail.tier = 'class_a';
          detail.approval_expires_at_ms = binding.expiresAtMs;
          detail.approval_ids = [binding.approvalId];
        }
      }
    }
  }

  return opts.detail ? detail : detail.tier;
}

/**
 * The set of PINNED approver public keys (base64url SPKI-DER strings) a relying
 * party trusts, from the same `approverKeys` map path (a) uses. Accepts either a
 * map of { keyId: { public_key } } (the EP-ASSURANCE-PROOF-v1 shape) or a plain
 * array/set of key strings. Used to decide whether a receipt-embedded approver
 * key may elevate the path-(b) tier. Never throws.
 */
function spkiFingerprint(value) {
  if (typeof value !== 'string') return null;
  try {
    const key = crypto.createPublicKey({ key: Buffer.from(value, 'base64url'), format: 'der', type: 'spki' });
    return crypto.createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex');
  } catch { return null; }
}

function findPinnedApproverKey(approverKeys: Obj | undefined | null, presentedKey: any, approver: any) {
  if (!approverKeys || typeof approverKeys !== 'object' || Array.isArray(approverKeys)) return null;
  const presentedFingerprint = spkiFingerprint(presentedKey);
  if (!presentedFingerprint || typeof approver !== 'string' || !approver) return null;
  const matches = Object.entries(approverKeys).filter(([name, entry]) => name.trim() !== ''
    && entry && typeof entry === 'object'
    && entry.approver_id === approver
    && spkiFingerprint(entry.public_key) === presentedFingerprint);
  if (matches.length !== 1) return null;
  // The relying party's own entry says what kind of key this is. Whoever holds a
  // software key can write "user verified" into a signature shaped like a
  // passkey's, so a key pinned as anything but `key_class: 'A'` never stands for
  // a person at a device. An entry that states no class keeps counting.
  const entry = matches[0][1];
  return entry.key_class === undefined || entry.key_class === null || entry.key_class === 'A' ? entry : null;
}

/** A quorum evidence doc must carry members with per-signer signoffs to be verifiable. */
function isQuorumEvidence(q) {
  return !!q && typeof q === 'object' && q.policy && Array.isArray(q.members) && q.members.length > 0
    && typeof q.action_hash === 'string' && q.action_hash.length > 0;
}
/** A device signoff must carry the WebAuthn assertion material to be verifiable. */
function isSignoffEvidence(s) {
  return !!s && typeof s === 'object' && s.context && s.webauthn;
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function businessAuthorizationSource(requirement) {
  if (!requirement || typeof requirement !== 'object') return null;
  const nested = requirement.business_authorization
    || requirement.businessAuthorization
    || requirement.authorization_requirement
    || requirement.authorizationRequirement
    || requirement.authorization_policy
    || requirement.authorizationPolicy
    || requirement.business_policy
    || requirement.control?.business_authorization
    || requirement.control?.authorization_requirement
    || requirement.control?.authorization_policy;
  if (nested && typeof nested === 'object' && !Array.isArray(nested)) return nested;
  const hasDirect = [
    'policy', 'business_policy', 'policy_id', 'policy_hash', 'tenant_id', 'allowed_approvers',
    'allowed_approver_subjects', 'allowed_approver_roles',
  ].some((field) => Object.prototype.hasOwnProperty.call(requirement, field));
  return hasDirect ? requirement : null;
}

/**
 * Normalize the relying party's business-authorization pin for one action.
 *
 * Canonical manifest shape:
 *   business_authorization: {
 *     policy: { id, hash }, tenant_id,
 *     allowed_approvers: [{ subject, role }]
 *   }
 *
 * Flat policy_id/policy_hash and approver aliases are accepted so an existing
 * manifest can add the control without changing its surrounding schema. Once
 * any part is configured, every part is required; a partial pin is invalid.
 */
export function businessAuthorizationRequirement(requirement) {
  const source = businessAuthorizationSource(requirement);
  if (!source) {
    return {
      configured: false, ok: true, reason: null,
      policy_id: null, policy_hash: null, tenant_id: null, allowed_approvers: [],
    };
  }
  const policy = source.policy && typeof source.policy === 'object' && !Array.isArray(source.policy)
    ? source.policy
    : (source.business_policy && typeof source.business_policy === 'object' && !Array.isArray(source.business_policy)
      ? source.business_policy : {});
  const root = requirement && typeof requirement === 'object' ? requirement : {};
  const policyId = nonEmptyString(source.policy_id ?? source.id ?? policy.policy_id ?? policy.id ?? root.policy_id);
  const policyHash = nonEmptyString(source.policy_hash ?? source.hash ?? policy.policy_hash ?? policy.hash ?? root.policy_hash);
  const tenantId = nonEmptyString(
    source.tenant_id ?? source.tenant ?? source.organization_id
    ?? root.tenant_id ?? root.tenant ?? root.organization_id,
  );
  const rawApprovers = source.allowed_approvers ?? source.approvers ?? source.approver_roster
    ?? root.allowed_approvers ?? root.approvers ?? root.approver_roster;
  const subjects = source.allowed_approver_subjects ?? source.approver_subjects
    ?? root.allowed_approver_subjects ?? root.approver_subjects;
  const roles = source.allowed_approver_roles ?? source.approver_roles
    ?? root.allowed_approver_roles ?? root.approver_roles;
  let allowed: { subject: string | null; role: string | null }[] = [];
  if (Array.isArray(rawApprovers)) {
    allowed = rawApprovers.map((entry) => {
      if (typeof entry === 'string') return { subject: entry, role: null };
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return { subject: null, role: null };
      return {
        subject: nonEmptyString(entry.subject ?? entry.approver ?? entry.principal_id),
        role: nonEmptyString(entry.role ?? entry.approver_role),
      };
    });
  } else if (Array.isArray(subjects)) {
    const validRoles = Array.isArray(roles) ? roles.filter((role) => nonEmptyString(role)) : [];
    allowed = subjects.flatMap((subject) => {
      if (!validRoles.length) return [{ subject: nonEmptyString(subject), role: null }];
      return validRoles.map((role) => ({ subject: nonEmptyString(subject), role }));
    });
  }
  const malformed = !policyId || !policyHash || !tenantId || allowed.length === 0
    || allowed.some((entry) => !entry.subject || !entry.role);
  const duplicate = new Set(allowed.map((entry) => `${entry.subject}\u0000${entry.role}`)).size !== allowed.length;
  return {
    configured: true,
    ok: !malformed && !duplicate,
    reason: malformed ? 'business_authorization_incomplete'
      : (duplicate ? 'business_authorization_duplicate_approver' : null),
    policy_id: policyId,
    policy_hash: policyHash,
    tenant_id: tenantId,
    allowed_approvers: allowed,
  };
}

function signedString(candidates) {
  const present = candidates.filter((value) => value !== undefined && value !== null);
  if (!present.length) return { ok: true, value: null };
  if (present.some((value) => !nonEmptyString(value))) return { ok: false, value: null };
  const distinct = [...new Set(present)];
  return distinct.length === 1 ? { ok: true, value: distinct[0] } : { ok: false, value: null };
}

function receiptRoleAssertions(receipt, tierResult) {
  const claim = receipt?.payload?.claim || {};
  const assertions: { subject: string; role: string }[] = [];
  const arrays = [claim.approvers, claim.approver_authorizations, claim.approver_roles];
  for (const entries of arrays) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const subject = nonEmptyString(entry.subject ?? entry.approver ?? entry.principal_id);
      const role = nonEmptyString(entry.role ?? entry.approver_role);
      if (subject && role) assertions.push({ subject, role });
    }
  }
  const singleSubject = nonEmptyString(claim.approver ?? claim.approver_subject);
  const singleRole = nonEmptyString(claim.approver_role ?? claim.role);
  if (singleSubject && singleRole) assertions.push({ subject: singleSubject, role: singleRole });

  if (tierResult?.quorum?.valid === true) {
    for (const member of (receipt?.payload?.quorum?.members || [])) {
      const subject = nonEmptyString(member?.signoff?.context?.approver);
      const role = nonEmptyString(member?.role);
      if (subject && role) assertions.push({ subject, role });
    }
  }
  return assertions;
}

function verifiedApproverSubjects(assurance, tierResult) {
  const subjects = new Set(Array.isArray(assurance?.approvers) ? assurance.approvers.filter(nonEmptyString) : []);
  if (tierResult?.signoff?.valid === true && nonEmptyString(tierResult.signoff.approver)) {
    subjects.add(tierResult.signoff.approver);
  }
  if (tierResult?.quorum?.valid === true) {
    for (const subject of (tierResult.quorum.approvers || [])) {
      if (nonEmptyString(subject)) subjects.add(subject);
    }
  }
  return [...subjects].sort();
}

/**
 * Verify signed business-policy and tenant fields plus the cryptographically
 * credited human approvers against one action's relying-party pins.
 * @returns {{required:boolean, ok:boolean, reason:string|null, expected:object, evaluated:{policy_id:string|null, policy_hash:string|null, tenant_id:string|null, approvers:{subject:string, roles:string[]}[]}}}
 */
export function verifyBusinessAuthorization({ requirement, receipt, assurance, tierResult }: {
  requirement?: any; receipt?: any; assurance?: any; tierResult?: any;
} = {}) {
  const expected = businessAuthorizationRequirement(requirement);
  const claim = receipt?.payload?.claim || {};
  const payload = receipt?.payload || {};
  const policyId = signedString([claim.policy_id, payload.policy_id]);
  const policyHash = signedString([claim.policy_hash, payload.policy_hash]);
  const tenantId = signedString([
    claim.tenant_id, claim.organization_id, payload.tenant_id, payload.organization_id,
  ]);
  const subjects = verifiedApproverSubjects(assurance, tierResult);
  const roleAssertions = receiptRoleAssertions(receipt, tierResult);
  const evaluatedApprovers = subjects.map((subject) => {
    const asserted = [...new Set(roleAssertions.filter((entry) => entry.subject === subject).map((entry) => entry.role))];
    return { subject, roles: asserted };
  });
  const evaluated = {
    policy_id: policyId.value,
    policy_hash: policyHash.value,
    tenant_id: tenantId.value,
    approvers: evaluatedApprovers,
  };
  const base = { required: expected.configured, ok: true, reason: null, expected, evaluated };
  if (!expected.configured) return base;
  if (!expected.ok) return { ...base, ok: false, reason: expected.reason };
  if (!policyId.ok) return { ...base, ok: false, reason: 'business_policy_id_ambiguous' };
  if (!policyHash.ok) return { ...base, ok: false, reason: 'business_policy_hash_ambiguous' };
  if (!tenantId.ok) return { ...base, ok: false, reason: 'business_tenant_ambiguous' };
  if (policyId.value !== expected.policy_id) return { ...base, ok: false, reason: 'business_policy_id_mismatch' };
  if (policyHash.value !== expected.policy_hash) return { ...base, ok: false, reason: 'business_policy_hash_mismatch' };
  if (tenantId.value !== expected.tenant_id) return { ...base, ok: false, reason: 'business_tenant_mismatch' };
  if (!subjects.length) return { ...base, ok: false, reason: 'business_approver_required' };

  for (const approver of evaluatedApprovers) {
    const allowedForSubject = expected.allowed_approvers.filter((entry) => entry.subject === approver.subject);
    if (!allowedForSubject.length) return { ...base, ok: false, reason: 'business_approver_not_allowed' };
    // The early `if (!expected.ok) return ...` above guarantees every allowed_approvers
    // entry has a non-null role (a null role would have made businessAuthorizationRequirement
    // mark the manifest malformed and expected.ok false).
    const allowedRoles = new Set(allowedForSubject.map((entry) => entry.role as string));
    if (approver.roles.length && !approver.roles.some((role) => allowedRoles.has(role))) {
      return { ...base, ok: false, reason: 'business_approver_role_not_allowed' };
    }
    // The manifest is the authoritative subject-to-role assignment. When the
    // receipt does not repeat a role, record the pinned role rather than trusting
    // an unsigned/free-text role label from elsewhere.
    if (!approver.roles.length) approver.roles = [...allowedRoles].sort();
  }
  return base;
}

/**
 * Create a gate.
 * @param {object} opts
 * @param {object} [opts.manifest]      EP-ACTION-RISK-MANIFEST-v0.1 (which actions are guarded, their tier)
 * @param {'refuse'|'pass'} [opts.unlistedActions='refuse'] what happens to a call
 *   that no manifest entry covers. 'refuse' answers `action_not_in_manifest`.
 *   'pass' lets a call that names an unlisted action run without a receipt and
 *   records it as `not_guarded`; use it only when one gate also sees harmless
 *   calls that you do not want to list. A call that names no action at all is
 *   refused in both modes, and an entry with `receipt_required: false` passes in
 *   both.
 * @param {string[]} [opts.trustedKeys] base64url SPKI-DER issuer keys you trust
 * @param {string|string[]} [opts.audience] the value, or values, that name you in
 *   receipts. A key says who issued a receipt, not for whom. An issuer that serves
 *   several relying parties with one key, such as the EMILIA hosted service, names the
 *   one it means in every receipt. Such a receipt runs an action here only when it names
 *   a value given here (`receipt_rejected:audience_mismatch`, `..:audience_unpinned`).
 *   Once this is set, a receipt that names nobody is refused (`..:audience_missing`).
 *   An empty value throws when the gate is built (`audience_option_invalid`).
 * @param {number} [opts.maxAgeSec=900] reject receipts older than this
 * @param {object} [opts.store]         durable, ownership-fenced, permanent consumption store
 * @param {object} [opts.capabilityStore] Marvel capability budget store. A
 *   capability run reserves here before the effect and commits after it.
 *   Production stores must explicitly mark durable and reconciliation-capable
 *   custody and implement register/reserve/commit/reconcile operations.
 * @param {string[]} [opts.capabilityTrustedIssuerKeys] pinned capability
 *   envelope issuer keys. Required when capabilityStore is configured.
 * @param {function|null} [opts.capabilityCaidResolver] relying-party-pinned resolver
 *   for `urn:emilia:scope:caid-set-v1`. Missing resolver fails CAID scope closed.
 * @param {boolean} [opts.allowEphemeralStore=false] explicit test/demo opt-in for in-memory consumption or capability state
 * @param {object} [opts.log]           evidence log (default in-memory, hash-chained)
 * @param {boolean} [opts.allowInlineKey=false] accept the receipt's own key (integrity, NOT trust)
 * @param {boolean} [opts.allowUnrecordedApproval=false] at the software tier, accept
 *   `allow_with_signoff` on the issuer's word. By default the receipt must record
 *   that the approval was given, or carry evidence of it that this gate verifies.
 *   Has no effect at Class A and quorum, and never waives a recorded refusal.
 * @param {object} [opts.keyRegistry] a key registry (createKeyRegistry) for rotation + revocation;
 *   if given it supersedes trustedKeys — a receipt is verified only against keys valid (and not
 *   revoked) at its issuance time.
 * @param {object} [opts.approverKeys] PINNED approver keys ({ keyId: { public_key, key_class } }).
 *   Used both for the pinned assurance-proof path and to authorize receipt-embedded
 *   approver keys under the self-contained embedded-evidence path.
 * @param {boolean} [opts.allowEmbeddedApproverKeys=false] allow one embedded key
 *   to earn Class-A integrity in demos. Embedded keys never establish quorum.
 * @param {object} [opts.quorumPolicy] global relying-party-pinned quorum rule
 * @param {object} [opts.quorumPolicies] action_type -> pinned quorum rule
 * @param {string|null} [opts.rpId] WebAuthn relying-party identifier. Required for
 *   built-in Class-A or quorum assurance verification.
 * @param {string[]} [opts.allowedOrigins] exact WebAuthn origins accepted by the
 *   relying party. Required for built-in Class-A or quorum verification.
 * @param {function|null} [opts.verifyAdmissibilityPacket] trusted relying-party hook.
 *   Required whenever an admissibility profile is pinned. It must authenticate
 *   the presented packet or recompute the verdict and return the trusted block.
 * @param {boolean} [opts.strictEvidence=true] make the evidence log strict (fail on record errors)
 * @param {() => number} [opts.now] clock source (defaults to Date.now)
 * @param {object|null} [opts.approver_keys] legacy snake_case alias for opts.approverKeys
 * @param {function|null} [opts.verifyAssurance] caller-supplied assurance verifier (assurance-proof path a)
 * @param {object} [opts.requiredAdmissibilityProfile] gate-level pinned admissibility profile {id, profile_hash}
 * @param {object} [opts.requiredFieldOriginProfile] gate-level field-origin profile pinned before admission
 * @param {object} [opts.fieldOriginTrustedKeys] issuer key pins for signed field-origin evidence
 * @param {object} [opts.fieldOriginExecutionProgram] optional customer-signed
 *   Bounded Execution Program whose named profile node pins the field-origin profile
 * @param {object} [opts.runtimeMonitor] runtime invariant monitor (defaults to createRuntimeMonitor)
 */
interface CreateGateOptions {
  manifest?: Obj | null;
  unlistedActions?: 'refuse' | 'pass';
  trustedKeys?: readonly string[];
  audience?: string | readonly string[] | null;
  maxAgeSec?: number;
  store?: any;
  log?: any;
  capabilityStore?: any;
  capabilityTrustedIssuerKeys?: string[];
  capabilityCaidResolver?: ((...args: any[]) => any) | null;
  allowInlineKey?: boolean;
  allowUnrecordedApproval?: boolean;
  allowEphemeralStore?: boolean;
  strictEvidence?: boolean;
  now?: number | (() => number);
  keyRegistry?: any;
  approverKeys?: Obj;
  approver_keys?: Obj | null;
  verifyAssurance?: ((...args: any[]) => any) | null;
  rpId?: string | null;
  allowedOrigins?: readonly string[];
  quorumPolicy?: Obj | null;
  quorumPolicies?: Obj;
  requiredAdmissibilityProfile?: Obj | null;
  verifyAdmissibilityPacket?: ((...args: any[]) => any) | null;
  requiredFieldOriginProfile?: Obj | null;
  fieldOriginTrustedKeys?: FieldOriginVerificationContext['trusted_keys'];
  fieldOriginExecutionProgram?: {
    artifact: Obj;
    verification_options: ExecutionProgramVerificationOptions;
    node_id: string;
  } | null;
  allowEmbeddedApproverKeys?: boolean;
  runtimeMonitor?: ReturnType<typeof createRuntimeMonitor> | null;
  providerEntryGuard?: ProviderEntryGuard | null;
}
export function createGate({ manifest = null, unlistedActions = 'refuse', trustedKeys = [], audience = null, maxAgeSec = 900, store, log, capabilityStore = null, capabilityTrustedIssuerKeys = [], capabilityCaidResolver = null, allowInlineKey = false, allowUnrecordedApproval = false, allowEphemeralStore = false, strictEvidence = true, now = Date.now, keyRegistry = null, approverKeys = {}, approver_keys = null, verifyAssurance = null, rpId = null, allowedOrigins = [], quorumPolicy = null, quorumPolicies = {}, requiredAdmissibilityProfile = null, verifyAdmissibilityPacket = null, requiredFieldOriginProfile = null, fieldOriginTrustedKeys = {}, fieldOriginExecutionProgram = null, allowEmbeddedApproverKeys = false, runtimeMonitor = createRuntimeMonitor({ now }), providerEntryGuard = null }: CreateGateOptions = {}) {
  // Keep provider-entry revalidation private and tied to the exact verified
  // receipt. Neither returned evidence nor an awaited integration hook can
  // replace these signed bytes with a different, later-expiring authorization.
  const providerEntryReceiptChecks = new WeakMap<object, () => ReturnType<typeof verifyEmiliaReceipt>>();
  const configuredRequiredAdmissibilityProfile = pinRequiredAdmissibilityProfile(
    requiredAdmissibilityProfile,
  );
  // Production key custody: a registry (rotation + revocation) supersedes a flat
  // trustedKeys list. A flat list is coerced to an always-valid registry, so
  // existing callers are unchanged.
  const registry = keyRegistry ? asKeyRegistry(keyRegistry) : (trustedKeys.length ? asKeyRegistry(trustedKeys) : null);
  const acceptedAudience = pinnedAudience({ audience }, 'EMILIA Gate');
  const usesActionControlManifest = manifest?.['@version'] === ACTION_CONTROL_MANIFEST_VERSION;
  if (!UNLISTED_ACTION_MODES.includes(unlistedActions)) {
    throw new Error("EMILIA Gate: unlistedActions must be 'refuse' (the default) or 'pass'");
  }
  if (manifest) {
    const m = usesActionControlManifest
      ? validateActionControlManifest(manifest)
      : validateActionRiskManifest(manifest);
    if (!m.ok) throw new Error(`EMILIA Gate: invalid ${usesActionControlManifest ? 'action-control' : 'action-risk'} manifest: ${m.errors.join('; ')}`);
    for (const [index, actionRequirement] of (manifest.actions || []).entries()) {
      if (actionRequirement?.receipt_required !== true) continue;
      const business = businessAuthorizationRequirement(actionRequirement);
      if (business.configured && !business.ok) {
        throw new Error(`EMILIA Gate: invalid action-risk manifest: actions[${index}].business_authorization ${business.reason}`);
      }
    }
  }
  if (allowInlineKey) {
    // eslint-disable-next-line no-console
    console.warn('EMILIA Gate: allowInlineKey=true accepts a receipt\'s OWN key. This proves INTEGRITY (the receipt was not tampered with) but NOT issuer TRUST (anyone can mint a receipt with their own key). Use for demos only; pin trustedKeys in production.');
  }
  if (capabilityStore && (typeof capabilityStore.registerCapability !== 'function'
      || typeof capabilityStore.reserveSpend !== 'function'
      || typeof capabilityStore.beginProviderEntry !== 'function'
      || typeof capabilityStore.recoverPreEntrySpend !== 'function'
      || typeof capabilityStore.commitSpend !== 'function'
      || typeof capabilityStore.reconcileSpend !== 'function')) {
    throw new Error('EMILIA Gate capabilityStore must implement registerCapability(), reserveSpend(), beginProviderEntry(), recoverPreEntrySpend(), commitSpend(), and reconcileSpend()');
  }
  if (capabilityStore && !allowEphemeralStore && !isSecureCapabilityStore(capabilityStore)) {
    throw new Error(
      'EMILIA Gate capabilityStore must be durable and reconciliation-capable. '
      + 'Pass allowEphemeralStore:true only for an explicit test/demo gate.',
    );
  }
  if (capabilityStore && (!Array.isArray(capabilityTrustedIssuerKeys)
      || capabilityTrustedIssuerKeys.length === 0
      || capabilityTrustedIssuerKeys.some((key) => typeof key !== 'string' || key.length === 0))) {
    throw new Error('EMILIA Gate capabilityTrustedIssuerKeys must explicitly pin at least one capability issuer');
  }
  const effectiveCapabilityTrustedIssuerKeys = [...capabilityTrustedIssuerKeys];
  // Replay defense is only sound if the store is shared, ownership-fenced, and
  // permanent. This is a security property in every environment; NODE_ENV must
  // never silently decide whether a receipt can be replayed.
  let consumption = store;
  if (!consumption) {
    if (!allowEphemeralStore) throw new Error(
      'EMILIA Gate requires a durable, ownership-fenced, permanent consumption store. '
      + 'Pass allowEphemeralStore:true only for an explicit test/demo gate.',
    );
    consumption = new MemoryConsumptionStore();
  }
  for (const method of ['consume', 'reserve', 'commit']) {
    if (typeof consumption?.[method] !== 'function') {
      throw new Error(`EMILIA Gate consumption store must implement ${method}()`);
    }
  }
  if (providerEntryGuard !== null && typeof providerEntryGuard !== 'function') {
    throw new Error('EMILIA Gate providerEntryGuard must be a function when configured');
  }
  let pinnedFieldOriginProfile: Obj | null = null;
  let pinnedFieldOriginTrustedKeys: FieldOriginVerificationContext['trusted_keys'] = {};
  let pinnedFieldOriginProgramBinding: Obj | null = null;
  if (requiredFieldOriginProfile) {
    try {
      fieldOriginProfileDigest(requiredFieldOriginProfile);
    } catch (error) {
      throw new Error(`EMILIA Gate: invalid requiredFieldOriginProfile: ${String((error as Error)?.message ?? error)}`);
    }
    if (!fieldOriginTrustedKeys || typeof fieldOriginTrustedKeys !== 'object'
        || Array.isArray(fieldOriginTrustedKeys)
        || Object.keys(fieldOriginTrustedKeys).length === 0) {
      throw new Error('EMILIA Gate: requiredFieldOriginProfile requires pinned fieldOriginTrustedKeys');
    }
    try {
      pinnedFieldOriginProfile = pinFieldOriginProfile(requiredFieldOriginProfile);
      pinnedFieldOriginTrustedKeys = pinFieldOriginTrustedKeys(fieldOriginTrustedKeys);
    } catch (error) {
      throw new Error(`EMILIA Gate: invalid fieldOriginTrustedKeys: ${String((error as Error)?.message ?? error)}`);
    }
  }
  if (fieldOriginExecutionProgram) {
    if (!pinnedFieldOriginProfile) {
      throw new Error('EMILIA Gate: fieldOriginExecutionProgram requires requiredFieldOriginProfile');
    }
    if (!fieldOriginExecutionProgram || typeof fieldOriginExecutionProgram !== 'object'
        || Array.isArray(fieldOriginExecutionProgram)
        || typeof fieldOriginExecutionProgram.node_id !== 'string'
        || !fieldOriginExecutionProgram.node_id) {
      throw new Error('EMILIA Gate: fieldOriginExecutionProgram is invalid');
    }
    const verifiedProgram = verifyBoundedExecutionProgram(
      fieldOriginExecutionProgram.artifact,
      fieldOriginExecutionProgram.verification_options,
    );
    if (!verifiedProgram.accepted || !verifiedProgram.program || !verifiedProgram.program_digest) {
      throw new Error(`EMILIA Gate: fieldOriginExecutionProgram refused: ${verifiedProgram.reason}`);
    }
    const node = verifiedProgram.program.nodes.find(
      (candidate) => candidate.node_id === fieldOriginExecutionProgram.node_id,
    );
    const profileDigest = fieldOriginProfileDigest(pinnedFieldOriginProfile);
    if (!node || node.action.mode !== 'profile'
        || node.action.profile_id !== pinnedFieldOriginProfile.profile_id
        || node.action.profile_digest !== profileDigest) {
      throw new Error('EMILIA Gate: fieldOriginExecutionProgram node does not pin the required field-origin profile');
    }
    pinnedFieldOriginProgramBinding = Object.freeze({
      program_id: verifiedProgram.program.program_id,
      program_version: verifiedProgram.program.version,
      program_digest: verifiedProgram.program_digest,
      authorizer_id: verifiedProgram.authorizer_id,
      authorization_digest: verifiedProgram.program.authorization_digest,
      tenant_id: verifiedProgram.program.tenant_id,
      audience: verifiedProgram.program.audience,
      node_id: node.node_id,
      profile_id: node.action.profile_id,
      profile_digest: node.action.profile_digest,
      claim_boundary: verifiedProgram.claim_boundary,
    });
  }
  if (providerEntryGuard !== null && typeof consumption?.release !== 'function') {
    throw new Error('EMILIA Gate providerEntryGuard requires a consumption store with release() for pre-effect refusals');
  }
  if (!allowEphemeralStore && !isSecureConsumptionStore(consumption)) {
    throw new Error(
      'EMILIA Gate requires a durable, ownership-fenced, permanent consumption store. '
      + 'Pass allowEphemeralStore:true only for an explicit test/demo gate.',
    );
  }
  const evidence = log || createEvidenceLog({ strict: strictEvidence });

  async function providerEntryVerdict({
    authorization,
    selector = {},
    observedAction = null,
    capability = null,
  }: {
    authorization?: Record<string, any> | null;
    selector?: Record<string, any>;
    observedAction?: Record<string, any> | null;
    capability?: Record<string, any> | null;
  }) {
    const requiredControlDomainId = requiredProviderEntryControlDomain(providerEntryGuard);
    if (requiredControlDomainId !== null && capability === null) {
      return Object.freeze({
        ok: false,
        reason: 'provider_entry_serialized_control_domain_required',
        status: 503,
        evidence: null,
        reservation: 'hold' as const,
      });
    }
    return evaluateProviderEntryGuard(
      providerEntryGuard,
      providerEntryContext({ authorization, selector, observedAction, capability, now }),
    );
  }

  /** The manifest entry that covers a call; null when the manifest does not list it. */
  function resolveRequirement(selector: Obj): Obj | null {
    if (!manifest) return null;
    const controlResolution = usesActionControlManifest
      ? resolveActionControl(manifest, selector)
      : null;
    const legacyResolution = usesActionControlManifest
      ? null
      : resolveActionRequirement(manifest, selector);
    // An unknown tool beside a familiar protocol comes back as a conflict. It
    // names no listed action, so it is unlisted and not contradictory.
    if (legacyResolution?.status === 'conflict' && !selectorNamesListedAction(manifest, selector)) return null;
    const raw = usesActionControlManifest
      ? (controlResolution?.status === 'one'
          ? controlResolution.action
          : (controlResolution?.status === 'ambiguous' || controlResolution?.status === 'conflict'
              ? {
                  action_type: 'manifest.selector_resolution',
                  receipt_required: true,
                  assurance_class: 'quorum',
                  __resolution_failure_reason: controlResolution.status === 'conflict'
                    ? 'manifest_selector_conflict'
                    : 'manifest_selector_ambiguous',
                  ambiguous_action_ids: controlResolution.action_ids,
                }
              : null))
      : (legacyResolution?.status === 'one'
          ? legacyResolution.action
          : (legacyResolution?.status === 'ambiguous' || legacyResolution?.status === 'conflict'
              ? {
                  action_type: 'manifest.selector_resolution',
                  receipt_required: true,
                  assurance_class: 'quorum',
                  __resolution_failure_reason: legacyResolution.status === 'conflict'
                    ? 'manifest_selector_conflict'
                    : 'manifest_selector_ambiguous',
                  ambiguous_action_ids: legacyResolution.action_ids,
                }
              : null));
    // An entry that asks no receipt opens the call, so the selector must name it.
    // `{ protocol: 'mcp' }` from a dispatcher that lost the tool is not the one
    // harmless tool on the list.
    if (raw?.receipt_required === false && !selectorNamesEntry(raw, selector)) return null;
    if (!raw || !usesActionControlManifest) return raw;
    // Action Control v0.2 keeps enforcement details under `control`; the Gate's
    // existing execution/business checks consume the normalized flat view.
    // The original object remains available under `control` for evidence.
    return {
      ...raw,
      execution_binding: raw.control?.execution_binding || raw.execution_binding,
      authorization: raw.control?.authorization || null,
      caid_selector: raw.control?.execution_binding?.caid_selector
        || raw.control?.caid_selector
        || raw.execution_binding?.caid_selector
        || null,
    };
  }

  function acquisitionChallengeOptions(requirement: Obj | null, selector: Obj, requiredTier: string, observed: Obj | null = null) {
    const observedHash = observed ? safeCanonicalHash(observed) : null;
    const acquisition = requirement?.authorization || requirement?.control?.authorization || undefined;
    return {
      status: RECEIPT_REQUIRED_STATUS,
      assuranceClass: requiredTier,
      maxAgeSec,
      manifest: selector.manifestUrl
        || (usesActionControlManifest ? manifest?.service?.manifest_url : null),
      // An acquisition endpoint whose POST contract requires an exact action
      // hash is a dead end unless this executor actually observed and hashed
      // the system-of-record action. Do not advertise a machine-completable
      // flow from a type-only challenge.
      authorization: !usesActionControlManifest || observedHash ? acquisition : undefined,
      requiredFields: requirement?.execution_binding?.required_fields
        || requirement?.control?.execution_binding?.required_fields
        || undefined,
      caidSelector: requirement?.caid_selector || requirement?.control?.caid_selector || undefined,
      actionHash: observedHash ? `sha256:${observedHash}` : undefined,
    };
  }

  async function check(input: Parameters<typeof checkOnce>[0] = {}) {
    const log = { recorded: false };
    try {
      return await checkOnce(input, log);
    } catch (error) {
      // No decision was possible, for example because a name in the selector is an object. The
      // attempt is recorded all the same: being absurd must not keep it out of the log.
      if (!log.recorded) {
        await recordEarlyRefusal({
          kind: 'decision', action: null, allow: false, status: RECEIPT_REQUIRED_STATUS, reason: 'check_failed',
          selector: selectorFields(input?.selector),
          receipt_id: input?.receipt?.payload?.receipt_id ?? null,
          subject: input?.receipt?.payload?.subject ?? null,
        });
      }
      throw error;
    }
  }

  async function checkOnce(input: {
    selector?: any; receipt?: any; observedAction?: any; consumptionMode?: string;
    fieldOriginEvidence?: any; admissibilityProfile?: any; reliancePacket?: any; admissibility?: any; capability?: any;
    requireListed?: boolean; requireReceipt?: boolean; requireSignedFields?: boolean;
  } = {}, log = { recorded: false }) {
    const { selector: givenSelector = {}, observedAction = null, fieldOriginEvidence = null, consumptionMode = 'consume', admissibilityProfile = null, reliancePacket: presentedPacket = null, admissibility = null, capability = null, requireListed = false, requireReceipt = false, requireSignedFields = false } = input;
    let receipt = input.receipt ?? null;
    const selector = selectorFields(givenSelector);
    let revalidateReceipt: (() => ReturnType<typeof verifyEmiliaReceipt>) | null = null;
    const requirement = /** @type {any} */ (resolveRequirement(selector));
    const action = requirement?.action_type || selector.action_type || selector.action || null;
    const guarded = Boolean(requirement && requirement.receipt_required !== false);
    const runtimeCycleId = runtimeMonitor?.beginCheck({
      action,
      receipt_id: receipt?.payload?.receipt_id ?? null,
    });
    // Assurance tier the action requires (cryptographically checked below). For a
    // manifest-guarded action the tier MUST be declared explicitly: never fall
    // back to the weakest 'software' tier because assurance_class was omitted —
    // that would let a guarded, possibly critical, action accept a bare
    // machine-signed receipt (a fail-open). A guarded requirement with no tier
    // is a misconfiguration and fails closed just below. Only selector-only
    // checks (no manifest requirement) use the documented 'software' default.
    const declaredRequiredTier = requirement
      ? requirement.assurance_class
      : selectorAssuranceClass(selector);
    const requiredTier = runtimeMonitor?.minimumAssuranceTier(declaredRequiredTier) ?? declaredRequiredTier;
    const pinnedQuorumPolicy = requirement?.quorum_policy
      || (quorumPolicies && typeof quorumPolicies === 'object' ? quorumPolicies[action] : null)
      || quorumPolicy;
    // Executor-observed action facts are a separate trusted input. A selector
    // only chooses the policy entry; caller-controlled selector metadata must
    // never stand in for the exact action that will cross the effect boundary.
    const observed = observedAction ?? null;
    const businessExpected = businessAuthorizationRequirement(requirement);
    let businessEvaluation: ReturnType<typeof verifyBusinessAuthorization> = {
      required: businessExpected.configured,
      ok: !businessExpected.configured,
      reason: null,
      expected: businessExpected,
      evaluated: { policy_id: null, policy_hash: null, tenant_id: null, approvers: [] },
    };

    async function decide(allow, status, reason, extra: Obj = {}) {
      const explained = reason;
      let runtimeExtra = {};
      // Cast to the real transition()/fail() runtime shape: the auto-inferred union
      // widens `ok` to `boolean` on both branches, which defeats the `!runtimeDecision.ok`
      // narrowing below (TS can't discriminate on a non-literal, same-typed property).
      const runtimeDecision = runtimeMonitor?.recordDecision(runtimeCycleId, {
        allow,
        status,
        reason,
        guarded,
        receipt_id: receipt?.payload?.receipt_id ?? null,
      }) as { ok: true } | { ok: false; reason: string; event: any } | undefined;
      if (runtimeDecision && !runtimeDecision.ok) {
        allow = false;
        status = RECEIPT_REQUIRED_STATUS;
        reason = runtimeDecision.reason;
        runtimeExtra = { runtime_monitor: runtimeDecision.event };
      }
      const entry = {
        kind: 'decision',
        at: new Date(typeof now === 'function' ? now() : now).toISOString(),
        action,
        allow,
        status,
        reason,
        selector: { ...selector },
        required_tier: requiredTier ?? null,
        receipt_id: receipt?.payload?.receipt_id ?? null,
        subject: receipt?.payload?.subject ?? null,
        observed_action_hash: observed ? safeCanonicalHash(observed) : null,
        business_authorization: businessEvaluation,
        evaluated_policy_id: businessEvaluation.evaluated.policy_id,
        evaluated_policy_hash: businessEvaluation.evaluated.policy_hash,
        evaluated_tenant_id: businessEvaluation.evaluated.tenant_id,
        evaluated_approvers: businessEvaluation.evaluated.approvers,
        ...extra,
        ...runtimeExtra,
      };
      let record;
      try {
        record = await evidence.record(entry);
      } catch (e) {
        // The decision could not be durably recorded. Fail CLOSED: never
        // authorize an action we cannot account for. Downgrade any allow to a
        // refusal and best-effort note the downgrade (non-fatal if that fails too).
        // The note is a short copy: what the log could not hold may be why it failed.
        allow = false;
        status = RECEIPT_REQUIRED_STATUS;
        reason = 'evidence_log_failed';
        try {
          record = await evidence.record(shortRecord({
            ...entry, allow: false, status, reason, reason_before_log: entry.reason, evidence_error: String((e as Error)?.message ?? e),
          }));
        } catch {
          record = null;
        }
      }
      log.recorded = Boolean(record);
      const out: {
        allow: any; status: any; reason: any; action: any; requirement: any; evidence: any;
        /** Which field of the action is missing or different, in words, or why the approval does not count. */
        detail?: string;
        challenge?: ReturnType<typeof receiptChallenge> & { rejected?: { reason: string; detail: string } }; header?: string;
        // Attached below via Object.defineProperty (non-enumerable) when a runtime
        // cycle is open; declared here so callers that read it stay type-checked.
        _runtime_cycle_id?: any;
      } = { allow, status, reason, action, requirement, evidence: record };
      if (allow && revalidateReceipt) providerEntryReceiptChecks.set(out, revalidateReceipt);
      if (runtimeCycleId) Object.defineProperty(out, '_runtime_cycle_id', {
        value: runtimeCycleId,
        enumerable: false,
      });
      if (!allow && Object.hasOwn(NO_RECEIPT_OPENS, reason)) {
        out.challenge = refusalWithoutRemedy(action, reason);
      } else if (!allow) {
        const challengeOptions = acquisitionChallengeOptions(requirement, selector, requiredTier, observed);
        out.challenge = receiptChallenge(action, reason, challengeOptions);
        out.header = receiptRequiredHeader({ action, ...challengeOptions });
        // The code stays what programs compare. The words name the field, never its value, or
        // say why the approval does not count, for example that it has expired.
        const detail = reason === explained
          ? extra.detail ?? extra.execution_binding?.detail ?? extra.assurance_detail : undefined;
        if (typeof detail === 'string' && detail !== reason) {
          out.detail = detail;
          out.challenge.rejected = { reason, detail };
        }
      }
      return out;
    }

    const runtimeSafeMode = runtimeMonitor?.getMode() !== RUNTIME_MONITOR_MODES.NORMAL;
    const runtimePreflight = runtimeMonitor?.preflight({ hasReceipt: Boolean(receipt) });
    if (runtimePreflight && !runtimePreflight.ok) {
      return decide(false, RECEIPT_REQUIRED_STATUS, runtimePreflight.reason, {
        runtime_mode: runtimePreflight.mode,
      });
    }
    if (requirement?.__resolution_ambiguous === true) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'manifest_selector_ambiguous', {
        ambiguous_action_ids: requirement.ambiguous_action_ids,
      });
    }
    if (requirement?.__resolution_failure_reason) {
      return decide(false, RECEIPT_REQUIRED_STATUS, requirement.__resolution_failure_reason, {
        ambiguous_action_ids: requirement.ambiguous_action_ids,
      });
    }
    // Deny by default: no manifest entry covers this call. A misspelled tool, a
    // forgotten route or a missing selector must never run without a receipt.
    // `unlistedActions: 'pass'` is the operator's explicit exception, for calls
    // that name some other action. It does not cover a call that names nothing or
    // names a listed action only in part, a call that spends a capability, or a
    // caller that says its action must be listed. Safe mode suspends it.
    if (manifest && !requirement && !(unlistedActions === 'pass' && !requireListed && !capability && !runtimeSafeMode
        && selectorNamesAction(selector) && !selectorNamesListedAction(manifest, selector))) {
      return decide(false, NO_RECEIPT_OPENS_STATUS, 'action_not_in_manifest', {
        required_tier: null,
        // The evidence log keeps plain JSON, which has no field without a value.
        selector: Object.fromEntries(Object.entries(selector).filter(([, value]) => value !== undefined)),
      });
    }
    // Without a manifest, only the selector says what a receipt must be for. If it
    // does not, a receipt for any other action would open this call.
    if (!manifest && !action) {
      return decide(false, NO_RECEIPT_OPENS_STATUS, 'action_not_named', { required_tier: null });
    }
    // The manifest lists this action as harmless, or the operator lets unlisted
    // actions pass. No receipt is checked, and the evidence says so. A runtime
    // safe mode disables this pass-through so every action must present
    // cryptographic signoff before the monitor permits execution again.
    if (manifest && (!requirement || requirement.receipt_required === false) && !runtimeSafeMode) {
      const detail = {
        manifest_action_id: requirement?.id ?? null,
        ...(requirement ? {} : { required_tier: null }),
      };
      return requireReceipt
        ? decide(false, NO_RECEIPT_OPENS_STATUS, 'action_not_guarded', detail)
        : decide(true, 200, 'not_guarded', detail);
    }
    // Guarded, but no receipt was presented.
    if (!receipt) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'receipt_required');
    }
    // A capability issuance receipt is not a bearer bypass around the budget
    // path. The marker is inside the signed claim; stripping it breaks the
    // receipt signature. Such a receipt is accepted only while the capability
    // executor supplies the signed envelope and durable budget context.
    if (receipt?.payload?.claim?.capability_only === true && !capability) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'capability_required');
    }
    // A manifest-guarded action that declares no assurance_class is a
    // misconfiguration. Fail CLOSED rather than defaulting to the weakest tier
    // (which would accept a bare machine-signed receipt for a guarded action).
    // validateActionRiskManifest also rejects such a manifest at author time;
    // this is defense in depth for a manifest loaded without re-validation.
    if (requirement && requirement.receipt_required !== false && !requiredTier) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'manifest_missing_assurance_class');
    }
    // Signature / freshness / action-binding / outcome. Production key custody:
    // resolve the issuer keys valid (and not revoked) at THIS receipt's issuance
    // time. A revoked or out-of-window key is excluded, so its signature does not
    // verify and the action is refused (fail closed).
    const effectiveKeys = registry
      ? registry.keysValidAt(receipt?.payload?.created_at)
      : trustedKeys;
    // A legacy EP-ACTION-RISK-MANIFEST-v0.1 entry that declares no
    // execution_binding.required_fields does not say which facts matter. When the
    // executor has supplied an observed action from its system of record, bind the
    // receipt to that whole action by its canonical hash: a fact that was signed
    // and is not observed refuses as well. validateActionRiskManifest rejects such
    // a manifest at author time; this is the enforcement-time floor for a manifest
    // loaded without re-validation. A receipt that carries no signed
    // canonical_action fails closed here rather than authorizing an unconstrained
    // mutation.
    const legacyUnboundGuardedAction = !usesActionControlManifest
      && Boolean(observed)
      && Boolean(requirement)
      && requirement?.receipt_required !== false
      && materialFieldsFor(requirement).length === 0;
    const bindsObservedAction = Boolean(observed)
      && (usesActionControlManifest || legacyUnboundGuardedAction);
    const observedActionHash = bindsObservedAction
      ? safeCanonicalHash(observed)
      : null;
    if (bindsObservedAction && !observedActionHash) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'observed_action_invalid', { detail: unreadableObservation(observed) });
    }
    const receiptPolicy = {
      trustedKeys: effectiveKeys,
      audience: acceptedAudience,
      allowInlineKey,
      action,
      maxAgeSec,
      now,
      ...(bindsObservedAction ? {
        actionHash: `sha256:${observedActionHash}`,
        // The declared field list and CAID selector remain an Action Control
        // v0.2 contract; the legacy fallback binds the whole canonical observed
        // action and asserts nothing the legacy manifest did not declare.
        ...(usesActionControlManifest ? {
          requiredFields: requirement?.execution_binding?.required_fields,
          caidSelector: requirement?.caid_selector || undefined,
        } : {}),
      } : {}),
    };
    let v = verifyEmiliaReceipt(receipt, { ...receiptPolicy, allowUnrecordedApproval });
    // An approval that the issuer did not record may still be proven by evidence
    // the receipt carries. That is settled with the assurance tier below.
    const approvalUnrecorded = v.reason === 'approval_not_recorded';
    if (approvalUnrecorded) v = verifyEmiliaReceipt(receipt, { ...receiptPolicy, allowUnrecordedApproval: true });
    if (!v.ok) {
      const detail = v.reason === 'action_hash_mismatch' ? wholeActionDifference(receipt, observed)
        : v.reason === 'signed_action_required_field_missing' ? `not signed in claim.canonical_action: ${JSON.stringify(v.detail)}`
          : undefined;
      return decide(false, RECEIPT_REQUIRED_STATUS, `receipt_rejected:${v.reason}`, { rejected: v, ...(detail ? { detail } : {}) });
    }
    const verifiedReceipt = structuredClone({
      '@version': receipt['@version'],
      payload: receipt.payload,
      signature: { algorithm: receipt.signature.algorithm, value: receipt.signature.value },
      ...(allowInlineKey ? { public_key: receipt.public_key } : {}),
    });
    // Later policy and recording stages must also refer to the verified
    // receipt, not a caller-owned object changed while reservation is pending.
    receipt = {
      ...receipt,
      payload: structuredClone(verifiedReceipt.payload),
      signature: structuredClone(verifiedReceipt.signature),
    };
    const verifiedKeys = [...effectiveKeys];
    revalidateReceipt = () => verifyEmiliaReceipt(verifiedReceipt, {
      trustedKeys: verifiedKeys, audience: acceptedAudience, allowInlineKey, action, maxAgeSec, now,
      allowUnrecordedApproval: approvalUnrecorded || allowUnrecordedApproval,
    });
    // Assurance tier. CRYPTOGRAPHICALLY VERIFIED — never inferred from
    // self-asserted payload fields. The credited tier is the HIGHER of two
    // independent proof paths:
    //   (a) pinned assurance proof (payload.assurance_proof verified against
    //       pinned approverKeys) or a caller-supplied verifyAssurance hook;
    //   (b) self-contained embedded per-signer evidence (EP-QUORUM-v1 /
    //       WebAuthn device signoff) re-verified via verifyQuorum /
    //       verifyWebAuthnSignoff (DoD audit fix).
    // A receipt that only CLAIMS a higher tier earns 'software' and is refused.
    const needRank = TIER_RANK[requiredTier];
    if (needRank === undefined) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'unknown_required_tier', { have_tier: 'software', need_tier: requiredTier, assurance_tier_source: 'cryptographic_verification' });
    }
    if (needRank >= TIER_RANK.class_a && typeof verifyAssurance !== 'function'
        && (typeof rpId !== 'string' || !rpId
          || !Array.isArray(allowedOrigins) || allowedOrigins.length === 0
          || allowedOrigins.some((origin) => typeof origin !== 'string' || !origin))) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'assurance_context_unpinned', {
        have_tier: 'software', need_tier: requiredTier,
        assurance_tier_source: 'cryptographic_verification',
      });
    }
    if (requiredTier === 'quorum' && typeof verifyAssurance !== 'function') {
      const policy = validatePinnedQuorumPolicy(pinnedQuorumPolicy);
      if (!policy.ok) {
        return decide(false, RECEIPT_REQUIRED_STATUS, policy.reason, {
          have_tier: 'software', need_tier: requiredTier,
          assurance_tier_source: 'cryptographic_verification',
        });
      }
    }
    // What the executor observed, compared with what the receipt signs. The high-risk
    // action packs define material fields that must be observed by the executor from the
    // system of record. A signed, harmless-looking claim cannot authorize a different real
    // mutation. Where no list of fields applies, and where the caller asks for it beside one,
    // every field of an observation that was passed has to be signed. An action that a
    // capability's signed scope already matched is compared with the base receipt in the
    // listed fields alone, unless the caller asks for all: that receipt says what the budget
    // is for and cannot name each spend. A difference is refused further down, after the
    // approval and the policy.
    const listedFields = materialFieldsFor(requirement);
    // A scope of exact digests covers the whole action. Any other covers what its resolver or its
    // limits look at, so a caller that asks for signed fields has all of them compared.
    const scopeProfile = capability ? matchedScopeProfile(observed) : undefined;
    const scopeDecides = scopeProfile !== undefined && (!requireSignedFields || scopeProfile === CAPABILITY_SCOPE_PROFILE);
    const compareObservation = () => verifyExecutionBinding({
      requirement,
      receipt,
      ...(listedFields.length > 0 || (passesObservation(input) && !scopeDecides) ? {
        observedAction: scopeDecides
          ? Object.fromEntries(Object.entries(observed).filter(([field]) => listedFields.includes(field)))
          : observed,
      } : {}),
      requireSignedFields: requireSignedFields && !scopeDecides,
    });
    const executionBinding = compareObservation();
    // A non-function clock fails closed here, as it does in verifyEmiliaReceipt.
    const approvalClock = typeof now === 'function' ? now : () => Number.NaN;
    const approvalBindingInputs = {
      now: approvalClock,
      observedAction: observed,
      // At Class A and quorum the people must have signed every field that was compared, not
      // only the issuer. Fields that differ are left to the refusal that names them.
      requiredFields: executionBinding.ok ? executionBinding.required_fields : listedFields,
    };
    const assurance = evaluateReceiptAssurance(receipt, requiredTier, {
      approverKeys: approver_keys || approverKeys,
      verifyAssurance,
      rpId,
      allowedOrigins,
      quorumPolicy: pinnedQuorumPolicy,
      ...approvalBindingInputs,
    });
    // detail:true guarantees receiptAssuranceTier returns the AssuranceTierDetail
    // object branch, not the plain tier string.
    const tierResult = receiptAssuranceTier(receipt, {
      rpId, allowedOrigins, detail: true, approverKeys: approver_keys || approverKeys,
      verifyAssurance, quorumPolicy: pinnedQuorumPolicy,
      // Trust-laundering guard: a receipt-embedded approver key does NOT elevate
      // the tier unless it is in the pinned approverKeys set, or the operator
      // explicitly opted into the self-contained embedded-evidence mode. DEFAULT OFF.
      allowEmbeddedApproverKeys,
      ...approvalBindingInputs,
    }) as AssuranceTierDetail;
    // Take the strongest tier either path proves.
    const have = (TIER_RANK[assurance.have] ?? 0) >= (TIER_RANK[tierResult.tier] ?? 0)
      ? assurance.have : tierResult.tier;
    if ((TIER_RANK[have] ?? 0) < needRank) {
      // The credited tier (from either proof path) is below what the action
      // requires. The canonical machine-readable reason is 'assurance_too_low';
      // main's proof-path detail (e.g. 'assurance_proof_required') is surfaced
      // separately so callers keep the diagnostic without changing the contract.
      return decide(false, RECEIPT_REQUIRED_STATUS, 'assurance_too_low', {
        have_tier: have, need_tier: requiredTier,
        assurance_tier_source: 'cryptographic_verification',
        assurance_detail: assurance.reason || null,
        tier_evidence: { quorum: tierResult.quorum, signoff: tierResult.signoff },
      });
    }
    // Only a software-tier action gets here without a proven approval.
    // `allow_with_signoff` then has nothing behind it: no record and no proof.
    if (approvalUnrecorded && have === 'software') {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'receipt_rejected:approval_not_recorded', {
        rejected: { ok: false, reason: 'approval_not_recorded' },
        have_tier: have, need_tier: requiredTier,
        assurance_tier_source: 'cryptographic_verification',
        tier_evidence: { quorum: tierResult.quorum, signoff: tierResult.signoff },
      });
    }
    // Storage and policy callbacks run between here and the provider call. When
    // an embedded human approval earned the tier, its signed expiry must still
    // hold at provider entry, exactly like the receipt's own freshness.
    const proofEarnedTier = (TIER_RANK[assurance.have] ?? 0) >= needRank;
    const approvalDeadlineMs = proofEarnedTier
      ? assurance.approvalExpiresAtMs ?? null
      : tierResult.approval_expires_at_ms;
    // An issuer chooses receipt ids, so it could wrap one human approval in many
    // receipts. Each approval that earned the tier is itself spent once.
    const spentApprovalIds: string[] = needRank < TIER_RANK.class_a ? []
      : (proofEarnedTier
        ? (typeof assurance.approvalId === 'string' ? [assurance.approvalId] : [])
        : tierResult.approval_ids);
    if (needRank >= TIER_RANK.class_a && typeof approvalDeadlineMs === 'number') {
      const revalidateBase = revalidateReceipt;
      revalidateReceipt = () => {
        const base = revalidateBase!();
        if (!base.ok) return base;
        const at = approvalClock();
        return Number.isFinite(at) && at < approvalDeadlineMs
          ? base
          : { ok: false, reason: 'assurance_approval_expired' };
      };
    }
    // Business authorization is a distinct trust root from receipt issuer
    // integrity and assurance tier. The signed claim must name the exact policy
    // id+hash and tenant this action requirement pins, and the humans who
    // cryptographically earned the tier must belong to its subject/role roster.
    // This runs BEFORE execution binding, admissibility, and receipt reservation.
    businessEvaluation = verifyBusinessAuthorization({
      requirement,
      receipt,
      assurance,
      tierResult,
    });
    if (!businessEvaluation.ok) {
      return decide(false, RECEIPT_REQUIRED_STATUS, businessEvaluation.reason, {
        have_tier: have,
        assurance_tier_source: 'cryptographic_verification',
      });
    }
    if (!executionBinding.ok) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'execution_binding_failed', { execution_binding: executionBinding, have_tier: have, assurance_tier_source: 'cryptographic_verification' });
    }
    // The caller still holds the observed object, and storage and policy callbacks run
    // between here and the provider call. A record that is edited in place meanwhile is not
    // the action that was compared, so the comparison has to hold again right before entry,
    // over the same fields and values: one may have been removed or added.
    const revalidateApproval = revalidateReceipt;
    revalidateReceipt = () => {
      const approval = revalidateApproval!();
      const again = compareObservation();
      const unchanged = again.ok && again.observed_hash === executionBinding.observed_hash
        && again.beside_list_hash === executionBinding.beside_list_hash
        && (!bindsObservedAction || safeCanonicalHash(observed) === observedActionHash);
      return !approval.ok || unchanged ? approval : { ok: false, reason: OBSERVED_ACTION_CHANGED };
    };
    let verifiedFieldOrigin: Obj | null = null;
    if (pinnedFieldOriginProfile) {
      if (!fieldOriginEvidence) {
        return decide(false, RECEIPT_REQUIRED_STATUS, 'field_origin_evidence_required', {
          field_origin: null,
          ...(pinnedFieldOriginProgramBinding
            ? { field_origin_program_binding: pinnedFieldOriginProgramBinding } : {}),
          have_tier: have,
          assurance_tier_source: 'cryptographic_verification',
        });
      }
      const clock = typeof now === 'function' ? now() : now;
      verifiedFieldOrigin = verifyFieldOriginEvidence(fieldOriginEvidence, {
        trusted_keys: pinnedFieldOriginTrustedKeys,
        pinned_profile: pinnedFieldOriginProfile,
        expected_relying_party_id: pinnedFieldOriginProfile.relying_party_id,
        observed_action: observed,
        now: new Date(clock).toISOString(),
      });
      if (!verifiedFieldOrigin.accepted) {
        return decide(false, RECEIPT_REQUIRED_STATUS, verifiedFieldOrigin.reason, {
          field_origin: verifiedFieldOrigin,
          ...(pinnedFieldOriginProgramBinding
            ? { field_origin_program_binding: pinnedFieldOriginProgramBinding } : {}),
          have_tier: have,
          assurance_tier_source: 'cryptographic_verification',
        });
      }
    }
    // OPT-IN admissibility pinning. When the caller pins a required admissibility
    // profile {id, profile_hash} (gate-level requiredAdmissibilityProfile, a
    // per-call admissibilityProfile, or selector.admissibilityProfile), the gate
    // REFUSES unless a presented reliance packet's admissibility block was computed
    // against the SAME pinned profile_hash AND carries an 'admissible' verdict. The
    // gate does NOT re-evaluate raw evidence and does NOT define the bar — the
    // relying party's own evaluator produced the verdict OFFLINE against its pinned
    // profile. Checked BEFORE consumption so a mismatch never burns the receipt.
    // When no profile is pinned, this whole block is inert — behavior is
    // byte-for-byte unchanged from the pre-admissibility gate.
    // A gate-level pin is configuration, not a request default. Request and
    // selector values may repeat it but can never weaken or replace it. Reject
    // a conflict before the trusted verifier and before receipt reservation.
    if (configuredRequiredAdmissibilityProfile) {
      for (const presentedPin of [admissibilityProfile, selector.admissibilityProfile]) {
        if (presentedPin && !sameAdmissibilityProfilePin(configuredRequiredAdmissibilityProfile, presentedPin)) {
          return decide(false, RECEIPT_REQUIRED_STATUS, 'admissibility_profile_override_mismatch', {
            pinned_profile: {
              id: configuredRequiredAdmissibilityProfile.id,
              profile_hash: configuredRequiredAdmissibilityProfile.profile_hash,
            },
            presented_profile: {
              id: presentedPin.id ?? null,
              profile_hash: presentedPin.profile_hash ?? null,
            },
            have_tier: have,
            assurance_tier_source: 'cryptographic_verification',
          });
        }
      }
    }
    const pinnedProfile = configuredRequiredAdmissibilityProfile
      || admissibilityProfile
      || selector.admissibilityProfile;
    let trustedAdmissibility: any = null;
    if (pinnedProfile) {
      const presentedAdmissibility = admissibility ?? presentedPacket ?? selector.reliancePacket ?? selector.admissibility ?? null;
      if (typeof verifyAdmissibilityPacket !== 'function') {
        return decide(false, RECEIPT_REQUIRED_STATUS, 'admissibility_verifier_required', {
          pinned_profile: { id: pinnedProfile.id ?? null, profile_hash: pinnedProfile.profile_hash ?? null },
          have_tier: have,
          assurance_tier_source: 'cryptographic_verification',
        });
      }
      try {
        trustedAdmissibility = await verifyAdmissibilityPacket({
          pinned_profile: structuredClone(pinnedProfile),
          presented: structuredClone(presentedAdmissibility),
          receipt: structuredClone(receipt),
          selector: structuredClone(selector),
          observed_action: observed === null ? null : structuredClone(observed),
        });
      } catch {
        return decide(false, RECEIPT_REQUIRED_STATUS, 'admissibility_verification_failed', {
          pinned_profile: { id: pinnedProfile.id ?? null, profile_hash: pinnedProfile.profile_hash ?? null },
          have_tier: have,
          assurance_tier_source: 'cryptographic_verification',
        });
      }
      const claimAssuranceCandidate = claimAssuranceResultCandidate(trustedAdmissibility);
      if (claimAssuranceCandidate !== null) {
        const expectedActionDigest = observed === null
          ? null
          : `sha256:${hashCanonical(observed)}`;
        const claimAssuranceResult = expectedActionDigest === null
          ? { ok: false as const, reason: 'executor_observed_action_required', block: null }
          : validateClaimAssuranceAdmissibilityResult(claimAssuranceCandidate, {
            expectedProfile: {
              id: pinnedProfile.id,
              profile_hash: pinnedProfile.profile_hash,
            },
            expectedActionDigest,
            requireAdmissible: true,
          });
        if (!claimAssuranceResult.ok) {
          return decide(
            false,
            RECEIPT_REQUIRED_STATUS,
            `claim_assurance_result_invalid:${claimAssuranceResult.reason}`,
            {
              pinned_profile: {
                id: pinnedProfile.id ?? null,
                profile_hash: pinnedProfile.profile_hash ?? null,
              },
              have_tier: have,
              assurance_tier_source: 'cryptographic_verification',
            },
          );
        }
        trustedAdmissibility = claimAssuranceResult.block;
      }
      const adm = verifyAdmissibilityAgainstPinnedProfile(pinnedProfile, trustedAdmissibility);
      if (!adm.ok) {
        return decide(false, RECEIPT_REQUIRED_STATUS, adm.reason, {
          admissibility_check: adm,
          pinned_profile: { id: pinnedProfile.id ?? null, profile_hash: pinnedProfile.profile_hash ?? null },
          have_tier: have,
          assurance_tier_source: 'cryptographic_verification',
        });
      }
    }
    const capabilityBinding = verifyCapabilityActionBinding({ capability, observedAction: observed });
    if (!capabilityBinding.ok) {
      return decide(false, RECEIPT_REQUIRED_STATUS, capabilityBinding.reason, {
        capability: {
          ...capabilitySummary(capability, capability?.operationId),
          ...capabilityBinding,
        },
        have_tier: have,
        assurance_tier_source: 'cryptographic_verification',
      });
    }
    // run() hands a copy of the observation to the provider-entry guard, and only once the
    // receipt is reserved. One that cannot be copied is refused before that, so the approval
    // stays good for the call that states its facts as data.
    const uncopyable = consumptionMode === 'reserve' ? uncopyableObservation(observed) : null;
    if (uncopyable !== null) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'observed_action_invalid', { detail: uncopyable });
    }
    // One-time consumption (replay defense). Require a stable, issuer-generated
    // receipt_id — never fall back to a content hash, whose canonicalization can
    // differ across language implementations and silently break replay detection
    // when services of different languages share a store.
    const receiptId = receipt?.payload?.receipt_id;
    if (!receiptId) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'receipt_rejected:missing_receipt_id');
    }
    // Tenant-scoped composite key (see consumptionScopeKey). The tenant
    // component is the receipt's SIGNED tenant identity — the same signed
    // extraction verifyBusinessAuthorization pins — never a caller-supplied
    // header. reserve/commit/release/consume all use this one key.
    const consumptionKey = consumptionScopeKey(businessEvaluation.evaluated.tenant_id, receiptId);
    let fresh;
    if (consumptionMode === 'reserve') {
      if (typeof consumption.reserve !== 'function') {
        return decide(false, RECEIPT_REQUIRED_STATUS, 'consumption_store_lacks_reserve', { consumption_key: consumptionKey });
      }
      fresh = await consumption.reserve(consumptionKey);
    } else if (consumptionMode === 'none') {
      fresh = true;
    } else {
      fresh = await consumption.consume(consumptionKey);
    }
    if (!fresh) {
      return decide(false, RECEIPT_REQUIRED_STATUS, 'replay_refused', { consumption_key: consumptionKey });
    }
    const approvalConsumptionKeys = consumptionMode === 'none' ? []
      : [...new Set(spentApprovalIds)].map(approvalConsumptionKey);
    for (const [index, key] of approvalConsumptionKeys.entries()) {
      const unspent = consumptionMode === 'reserve'
        ? await consumption.reserve(key)
        : await consumption.consume(key);
      if (unspent) continue;
      // Nothing has reached the provider. Give back only what this call reserved;
      // the approval that was already spent stays spent.
      if (consumptionMode === 'reserve' && typeof consumption.release === 'function') {
        for (const held of [consumptionKey, ...approvalConsumptionKeys.slice(0, index)]) {
          await consumption.release(held);
        }
      }
      return decide(false, RECEIPT_REQUIRED_STATUS, 'replay_refused', {
        consumption_key: consumptionKey, replayed_approval_key: key,
      });
    }
    const allowExtra: Obj = {
      signer: v.signer,
      outcome: v.outcome,
      have_tier: have,
      assurance_tier_source: 'cryptographic_verification',
      execution_binding: executionBinding,
      ...(verifiedFieldOrigin ? { field_origin: verifiedFieldOrigin } : {}),
      ...(pinnedFieldOriginProgramBinding
        ? { field_origin_program_binding: pinnedFieldOriginProgramBinding } : {}),
      consumption_mode: consumptionMode,
      // The exact store key this decision reserved/consumed, so commit/release
      // later transition the SAME tenant-scoped key (never a re-derivation
      // that could drift from what was reserved).
      consumption_key: consumptionKey,
      ...(approvalConsumptionKeys.length > 0
        ? { approval_consumption_keys: approvalConsumptionKeys } : {}),
      ...(capability ? { capability: { ...capabilitySummary(capability, capability?.operationId), ...capabilityBinding } } : {}),
    };
    // Carry the admissibility block (from the presented packet) onto the decision
    // so a reliance packet built from this decision embeds the verdict the relying
    // party's evaluator computed. Only when something was actually presented.
    const presentedAdmForAllow = pinnedProfile
      ? trustedAdmissibility
      : (admissibility ?? presentedPacket ?? selector.reliancePacket ?? selector.admissibility ?? null);
    if (presentedAdmForAllow) {
      const admBlock = presentedAdmForAllow.admissibility !== undefined ? presentedAdmForAllow.admissibility : presentedAdmForAllow;
      if (admBlock) allowExtra.admissibility = admBlock;
    }
    return decide(true, 200, 'allow', allowExtra);
  }

  async function requestGateInput(req, opts: GateCallOpts = {}) {
    let selector = typeof opts.selector === 'function'
      ? await opts.selector(req)
      : { ...(opts.selector || {}) };
    if (!selector || typeof selector !== 'object' || Array.isArray(selector)) selector = {};
    if (opts.action && !selector.action_type) {
      selector.action_type = typeof opts.action === 'function' ? await opts.action(req) : opts.action;
    }
    let receipt = typeof opts.receipt === 'function' ? await opts.receipt(req) : (opts.receipt ?? null);
    if (!receipt) {
      const hdr = req.headers?.['x-emilia-receipt'];
      if (hdr) receipt = parseReceiptCarrier(hdr);
      if (!receipt && req.body?.emilia_receipt) receipt = req.body.emilia_receipt;
    }
    const observedAction = typeof opts.observedAction === 'function'
      ? await opts.observedAction(req)
      : (opts.observedAction ?? req.emiliaObservedAction);
    const observes = passesObservation(opts) || passesObservation(req, 'emiliaObservedAction');
    const fieldOriginEvidence = typeof opts.fieldOriginEvidence === 'function'
      ? await opts.fieldOriginEvidence(req)
      : (opts.fieldOriginEvidence || req.emiliaFieldOriginEvidence || null);
    const admissibilityProfile = typeof opts.admissibilityProfile === 'function'
      ? await opts.admissibilityProfile(req)
      : (opts.admissibilityProfile ?? null);
    const presentedPacket = typeof opts.reliancePacket === 'function'
      ? await opts.reliancePacket(req)
      : (opts.reliancePacket ?? opts.admissibility ?? null);
    const capability = typeof opts.capability === 'function'
      ? await opts.capability(req)
      : (opts.capability ?? req.emiliaCapability ?? req.body?.emilia_capability ?? null);
    return {
      selector, receipt, ...(observes ? { observedAction } : {}), fieldOriginEvidence, admissibilityProfile, reliancePacket: presentedPacket, capability, requireListed: Boolean(opts.requireListed), requireReceipt: Boolean(opts.requireReceipt), requireSignedFields: Boolean(opts.requireSignedFields),
    };
  }

  function sendRefusal(res, authorization) {
    if (typeof res?.setHeader === 'function' && authorization.header) {
      res.setHeader(RECEIPT_REQUIRED_HEADER, authorization.header);
    }
    if (typeof res?.setHeader === 'function') {
      res.setHeader('content-type', 'application/problem+json');
      res.setHeader('cache-control', 'no-store');
    }
    if (typeof res?.status === 'function' && typeof res?.json === 'function') {
      return res.status(authorization.status).json(authorization.challenge);
    }
    if (res) res.statusCode = authorization.status;
    if (typeof res?.end === 'function') {
      return res.end(JSON.stringify(authorization.challenge));
    }
    return authorization;
  }

  /**
   * Express/Connect route wrapper. The route handler itself is the effect
   * callback owned by gate.run(), so authorization, receipt reservation,
   * execution, consumption, and evidence form one lifecycle.
   */
  function route(handler, opts: GateCallOpts = {}) {
    if (typeof handler !== 'function') throw new Error('EMILIA Gate route(): handler is required');
    return async function emiliaGateRoute(req, res) {
      const input = await requestGateInput(req, opts);
      const out: GateRunResult = await run(input, async (authorization, operationContext) => {
        req.emiliaGate = authorization;
        if (operationContext && Object.hasOwn(operationContext, 'providerEntryEvidence')) {
          req.emiliaProviderEntryEvidence = operationContext.providerEntryEvidence;
          return handler(req, res, authorization, operationContext);
        }
        return handler(req, res, authorization);
      });
      if (!out.ok) return sendRefusal(res, out.refusal || out.authorization);
      req.emiliaGate = out.authorization;
      req.emiliaGateExecution = out.execution;
      req.emiliaReliancePacket = out.packet;
      return out.result;
    };
  }

  /**
   * @deprecated Middleware cannot prove that code after next() actually ran.
   * It therefore fails closed without parsing or consuming a presented receipt.
   * Use gate.route(handler, opts), gate.guard(), or gate.run().
   */
  function middleware(opts: GateCallOpts = {}) {
    return async function emiliaGateDeprecatedMiddleware(req, res) {
      const selector = typeof opts.selector === 'function'
        ? await opts.selector(req)
        : { ...(opts.selector || {}) };
      const action = (selector && (selector.action_type || selector.action))
        || (typeof opts.action === 'function' ? await opts.action(req) : opts.action)
        || null;
      const reason = 'unsafe_middleware_deprecated';
      const challenge = receiptChallenge(action, reason, {
        status: RECEIPT_REQUIRED_STATUS,
        assuranceClass: selector?.assurance_class || null,
        maxAgeSec,
        manifest: selector?.manifestUrl,
      });
      const authorization = {
        allow: false,
        status: RECEIPT_REQUIRED_STATUS,
        reason,
        action,
        challenge,
        header: receiptRequiredHeader({ action, assuranceClass: selector?.assurance_class || null, maxAgeSec }),
      };
      return sendRefusal(res, authorization);
    };
  }

  /**
   * Emit a post-execution receipt bound to a prior authorization decision — the
   * "execution emits proof" half of the loop (maps to the EP Commit seal). It
   * commits to the exact authorization decision (`authorizes_decision` = that
   * decision's evidence hash), so authorization and execution are one chain.
   */
  async function recordExecution({ authorization, outcome = 'executed', detail, observedAction = null, executionBinding = null }: {
    authorization?: any; outcome?: string; detail?: any; observedAction?: any; executionBinding?: any;
  } = {}) {
    const auth = authorization?.evidence || authorization || {};
    const authorizationBinding = authorization?.evidence?.execution_binding
      || authorization?.execution_binding
      || executionBinding
      || null;
    const boundExecution = bindExecutionProof({
      authorization,
      observedAction,
      binding: authorizationBinding,
    });
    return evidence.record({
      kind: 'execution',
      at: new Date(typeof now === 'function' ? now() : now).toISOString(),
      authorizes_decision: auth.hash ?? null,
      action: authorization?.action ?? auth.action ?? null,
      receipt_id: auth.receipt_id ?? null,
      outcome, // 'executed' | 'failed'
      observed_action_hash: observedAction ? safeCanonicalHash(observedAction) : null,
      execution_binding: boundExecution,
      ...(detail !== undefined ? { detail } : {}),
    });
  }

  /**
   * Record a refusal that came before check() could decide. Nothing in it was verified, so it is
   * always a short copy. It stays a refusal when the log fails.
   */
  async function recordEarlyRefusal(entry: Obj) {
    const record = shortRecord({ at: new Date(typeof now === 'function' ? now() : now).toISOString(), ...entry });
    for (let tries = 0; tries < 2; tries += 1) {
      try { return await evidence.record(record); } catch { /* once more, as check() does */ }
    }
    return null;
  }

  async function refuseCapability(selector: Obj, refusal: Parameters<typeof capabilityRefusal>[0] = {}) {
    const { capability } = refusal;
    const event = await recordEarlyRefusal({
      kind: 'decision',
      action: resolveRequirement(selector)?.action_type || selector.action_type || selector.action || null,
      allow: false,
      status: refusal.status ?? CAPABILITY_FAILURE_STATUS,
      reason: refusal.reason,
      selector: { ...selector },
      receipt_id: capability?.capabilityReceipt?.receipt?.payload?.receipt_id ?? null,
      subject: capability?.capabilityReceipt?.receipt?.payload?.subject ?? null,
      capability: capabilitySummary(capability),
    });
    return capabilityRefusal({ ...refusal, event });
  }

  async function recordCapabilityEvent({ authorization, capability, outcome, reason = null, providerEntryEvidence = undefined }: {
    authorization?: any; capability?: any; outcome?: string; reason?: any; providerEntryEvidence?: any;
  } = {}) {
    return evidence.record({
      kind: 'capability',
      at: new Date(typeof now === 'function' ? now() : now).toISOString(),
      authorizes_decision: authorization?.evidence?.hash ?? null,
      action: authorization?.action ?? null,
      ...capabilitySummary(capability, capability?.operationId),
      outcome,
      ...(reason ? { reason } : {}),
      ...(providerEntryEvidence !== undefined
        ? { provider_entry_evidence: providerEntryEvidence }
        : {}),
    });
  }

  function capabilityRefusal({ authorization = null, capability = null, reason, detail = undefined, status = CAPABILITY_FAILURE_STATUS, event = null, providerEntryEvidence = undefined }: {
    authorization?: any; capability?: any; reason?: any; detail?: string; status?: number; event?: any; providerEntryEvidence?: any;
  } = {}): {
    ok: false; status: any; body: any; authorization: any; refusal: any; capability: any; evidence: any;
    provider_entry_evidence?: any;
    result?: undefined; execution?: undefined; packet?: undefined;
  } {
    const body = {
      rejected: {
        type: 'capability',
        reason,
        ...(detail ? { detail } : {}),
        ...capabilitySummary(capability, capability?.operationId),
      },
    };
    return {
      ok: false,
      status,
      body,
      authorization,
      refusal: {
        allow: false,
        status,
        reason,
        ...(detail ? { detail } : {}),
        action: authorization?.action ?? null,
        challenge: body,
        header: null,
      },
      capability: {
        reason,
        ...capabilitySummary(capability, capability?.operationId),
        ...(providerEntryEvidence !== undefined
          ? { provider_entry_evidence: providerEntryEvidence }
          : {}),
      },
      evidence: event,
      ...(providerEntryEvidence !== undefined
        ? { provider_entry_evidence: providerEntryEvidence }
        : {}),
    };
  }

  /**
   * Capability-backed execution is the real Marvel guard path. The ordinary
   * EP receipt is verified first without consuming it; the capability store
   * then reserves the exact observed monetary amount before the effect. A
   * successful effect commits the reservation, while an exception commits it
   * as indeterminate so the budget can never silently reopen.
   */
  async function runCapability({ selector = {}, receipt = null, observedAction = null, fieldOriginEvidence = null, admissibilityProfile = null, reliancePacket: presentedPacket = null, admissibility = null, capability = null, requireReceipt = false, requireSignedFields = false }: {
    selector?: any; receipt?: any; observedAction?: any; fieldOriginEvidence?: any; admissibilityProfile?: any;
    reliancePacket?: any; admissibility?: any; capability?: any; requireReceipt?: boolean; requireSignedFields?: boolean;
  } = {}, fn, opts: GateCallOpts = {}): Promise<
    | ReturnType<typeof capabilityRefusal>
    | { ok: true; result: any; authorization: any; execution: any; packet: any; capability: any; status?: undefined; body?: undefined; refusal?: undefined; evidence?: undefined }
    | { ok: false; status: any; body: any; authorization: any; refusal: any; capability: any; result?: undefined; execution?: undefined; packet?: undefined; evidence?: undefined }
  > {
    if (!capabilityStore) return refuseCapability(selector, { capability, reason: 'capability_store_required', status: 500 });
    if (!capability || typeof capability !== 'object' || Array.isArray(capability)
        || !capability.capabilityReceipt || !capability.action) {
      return refuseCapability(selector, { capability, reason: 'capability_request_invalid' });
    }
    if (typeof capability.operationId !== 'string' || capability.operationId.length === 0
        || Buffer.byteLength(capability.operationId, 'utf8') > 128) {
      return refuseCapability(selector, { capability, reason: 'capability_operation_id_required' });
    }
    const operationId = capability.operationId;
    const context = { ...capability, operationId };
    const baseReceipt = capability.capabilityReceipt.receipt;
    if (receipt && safeCanonicalHash(receipt) !== safeCanonicalHash(baseReceipt)) {
      return refuseCapability(selector, { capability: context, reason: 'capability_receipt_mismatch' });
    }

    let authorization: any = null;
    let effectError: unknown = null;
    let providerEntryReceiptReason: string | null = null;
    let providerCallbackInvoked = false;
    const capabilityGate = {
      check: (input = {}) => check({
        ...input,
        fieldOriginEvidence,
        requireReceipt,
        requireSignedFields,
        capability: {
          capabilityReceipt: context.capabilityReceipt,
          action: context.action,
          operationId,
        },
      }),
    };
    const executeAction = async (_action, executionContext) => {
      authorization = executionContext.authorization;
      const runtimeCycleId = authorization?._runtime_cycle_id;
      const runtimeStart = runtimeMonitor?.beginExecution(runtimeCycleId, authorization) as
        { ok: true } | { ok: false; reason: string; event: any } | undefined;
      if (runtimeStart && !runtimeStart.ok) {
        const error = new Error(`EMILIA Gate runtime monitor refused capability execution (${runtimeStart.reason})`) as Error & { code?: string };
        error.code = 'EMILIA_RUNTIME_MONITOR_REFUSED';
        throw error;
      }
      const entryReceipt = providerEntryReceiptChecks.get(authorization)?.();
      // The scope matched a copy that nobody can edit. The caller still holds the original,
      // and fn may act on it.
      const copyHash = (value: unknown) => {
        try { return hashCanonical(structuredClone(value)); } catch { return null; }
      };
      const unchanged = copyHash(observedAction ?? context.action) === copyHash(executionContext.observed_action);
      if ((entryReceipt && !entryReceipt.ok) || !unchanged) {
        // The capability store has already durably entered its provider phase.
        // Do not invoke fn with expired base authority or for a changed action, and do
        // not reopen that phase: the capability executor will preserve an indeterminate spend.
        providerEntryReceiptReason = entryReceipt && !entryReceipt.ok
          ? `receipt_rejected:${entryReceipt.reason}` : OBSERVED_ACTION_CHANGED;
        runtimeMonitor?.effectFailed(runtimeCycleId);
        throw new Error(`EMILIA Gate ${providerEntryReceiptReason}`);
      }
      try {
        providerCallbackInvoked = true;
        const value = await fn(authorization, {
          operationId,
          providerIdempotencyKey: operationId,
          actionDigest: executionContext.action_digest,
          observedAction: executionContext.observed_action,
          ...(Object.hasOwn(executionContext, 'provider_entry_evidence')
            ? { providerEntryEvidence: executionContext.provider_entry_evidence }
            : {}),
        });
        runtimeMonitor?.effectReturned(runtimeCycleId);
        return value;
      } catch (error) {
        effectError = error;
        runtimeMonitor?.effectFailed(runtimeCycleId);
        throw error;
      }
    };
    const executorInput = {
      capabilityReceipt: context.capabilityReceipt,
      action: context.action,
      store: capabilityStore,
      gate: capabilityGate,
      selector,
      observedAction,
      trustedIssuerKeys: effectiveCapabilityTrustedIssuerKeys,
      resolveCaid: capabilityCaidResolver,
      operationId,
      now,
      executeAction,
      providerEntryGuard,
    };
    const capabilityResult = Array.isArray(context.shares)
      ? await executeWithThreshold(/** @type {any} */ ({ ...executorInput, shares: context.shares }))
      : await executeWithCapability(/** @type {any} */ ({ ...executorInput, secret: context.secret }));
    const capabilityHasProviderEntryEvidence = Object.hasOwn(
      capabilityResult,
      'provider_entry_evidence',
    );

    authorization = authorization || capabilityResult.authorization || null;
    const runtimeCycleId = authorization?._runtime_cycle_id;
    if (capabilityResult.ok) {
      runtimeMonitor?.consumptionCommitted(runtimeCycleId);
      if (opts.recordExecution === false) {
        runtimeMonitor?.executionSkipped(runtimeCycleId);
        return { ok: true, result: capabilityResult.result, authorization, execution: null, packet: null, capability: capabilityResult };
      }
      let execution: any = null;
      try {
        execution = await recordExecution({
          authorization,
          outcome: 'executed',
          observedAction,
          detail: {
            capability: { ...capabilitySummary(context, operationId), outcome: 'executed' },
            ...(capabilityHasProviderEntryEvidence
              ? { provider_entry_evidence: capabilityResult.provider_entry_evidence }
              : {}),
          },
        });
        runtimeMonitor?.executionRecorded(runtimeCycleId);
        const packet = await reliancePacket({ authorization, execution });
        return { ok: true, result: capabilityResult.result, authorization, execution, packet, capability: capabilityResult };
      } catch (error) {
        throw gateOutcomeError(error, {
          outcome: 'executed',
          reason: execution ? 'reliance_packet_unavailable' : 'execution_evidence_unavailable',
          authorization,
          execution,
          result: capabilityResult.result,
          providerEntryEvidence: capabilityResult.provider_entry_evidence,
        });
      }
    }

    if (capabilityResult.reason === 'effect_indeterminate'
      || capabilityResult.reason === 'capability_commit_indeterminate') {
      if (capabilityResult.reason === 'effect_indeterminate') runtimeMonitor?.consumptionCommitted(runtimeCycleId);
      let execution: any = null;
      if (opts.recordExecution !== false) {
        try {
          execution = await recordExecution({
            authorization,
            outcome: 'indeterminate',
            observedAction,
            detail: {
              code: providerCallbackInvoked
                ? 'effect_attempted_outcome_unknown'
                : 'provider_entry_committed_effect_not_invoked',
              ...(providerEntryReceiptReason
                ? { receipt_revalidation_reason: providerEntryReceiptReason }
                : {}),
              capability: { ...capabilitySummary(context, operationId), outcome: 'indeterminate' },
              ...(capabilityHasProviderEntryEvidence
                ? { provider_entry_evidence: capabilityResult.provider_entry_evidence }
                : {}),
            },
          });
        } catch (error) {
          throw gateOutcomeError(effectError ?? error, {
            outcome: 'indeterminate',
            reason: 'execution_evidence_unavailable',
            authorization,
            execution: null,
            providerEntryEvidence: capabilityResult.provider_entry_evidence,
          });
        }
      }
      if (capabilityResult.reason === 'effect_indeterminate' && opts.recordExecution !== false) {
        runtimeMonitor?.executionRecorded(runtimeCycleId);
      }
      if (effectError) {
        throw gateOutcomeError(effectError, {
          outcome: 'indeterminate',
          reason: capabilityResult.reason,
          authorization,
          execution,
          providerEntryEvidence: capabilityResult.provider_entry_evidence,
        });
      }
      return capabilityRefusal({
        authorization,
        capability: context,
        reason: capabilityResult.reason,
        event: execution,
        providerEntryEvidence: capabilityResult.provider_entry_evidence,
      });
    }

    if (authorization?.allow === true) {
      let event: any = null;
      try {
        event = await recordCapabilityEvent({
          authorization,
          capability: context,
          outcome: 'refused',
          reason: capabilityResult.reason,
          providerEntryEvidence: capabilityResult.provider_entry_evidence,
        });
      } catch (error) {
        throw gateOutcomeError(error, {
          outcome: 'refused',
          reason: 'capability_evidence_unavailable',
          authorization,
          execution: null,
          result: capabilityResult,
          providerEntryEvidence: capabilityResult.provider_entry_evidence,
        });
      }
      runtimeMonitor?.capabilityRefused(runtimeCycleId);
      return capabilityRefusal({
        authorization,
        capability: context,
        reason: capabilityResult.reason,
        status: capabilityResult.status ?? CAPABILITY_FAILURE_STATUS,
        event,
        providerEntryEvidence: capabilityResult.provider_entry_evidence,
      });
    }
    if (authorization) {
      return {
        ok: false,
        status: authorization.status,
        body: authorization.challenge,
        authorization,
        refusal: authorization,
        capability: { reason: capabilityResult.reason, ...capabilitySummary(context, operationId) },
      };
    }
    return refuseCapability(selector, { capability: context, reason: capabilityResult.reason, status: RECEIPT_REQUIRED_STATUS });
  }

  /**
   * Recommended end-to-end path. Reserves the receipt, runs the side effect,
   * commits one-time consumption after the effect attempt, and records execution.
   * Once the executor is invoked, an exception is an INDETERMINATE outcome: the
   * external effect may have happened before its response was lost. The receipt
   * is therefore committed (or left reserved if the store is unavailable),
   * never released automatically. Callers that need retries must make the
   * downstream effect idempotent under the receipt id and reconcile its result.
   */
  async function run(input: {
    selector?: any; receipt?: any; observedAction?: any; fieldOriginEvidence?: any; admissibilityProfile?: any;
    reliancePacket?: any; admissibility?: any; capability?: any; requireListed?: boolean; requireReceipt?: boolean;
    requireSignedFields?: boolean;
  } = {}, fn, opts: GateCallOpts = {}): Promise<
    | Awaited<ReturnType<typeof runCapability>>
    | { ok: false; status: any; body: any; authorization: any; provider_entry_evidence?: any; result?: undefined; execution?: undefined; packet?: undefined }
    | { ok: true; result: any; authorization: any; execution: any; packet: any; provider_entry_evidence?: any; status?: undefined; body?: undefined }
  > {
    if (typeof fn !== 'function') throw new Error('EMILIA Gate run(): fn is required');
    const { selector: givenSelector = {}, receipt = null, observedAction = null, fieldOriginEvidence = null, admissibilityProfile = null, reliancePacket: presentedPacket = null, admissibility = null, capability = null, requireListed = false, requireReceipt = false, requireSignedFields = false } = input;
    const selector = selectorFields(givenSelector);
    // A lookup that found nothing, or none where fields have to be compared. The capability
    // executor would go on with the action that the caller put into the capability, and nobody
    // would notice that the executor never said what is about to happen.
    if (capability && observedAction === null
        && (passesObservation(input) || requireSignedFields || materialFieldsFor(resolveRequirement(selector)).length > 0)) {
      return refuseCapability(selector, {
        capability, reason: 'execution_binding_failed', status: RECEIPT_REQUIRED_STATUS, detail: unreadableObservation(observedAction),
      });
    }
    if (capability) {
      return runCapability({ selector, receipt, observedAction, fieldOriginEvidence, admissibilityProfile, reliancePacket: presentedPacket, admissibility, capability, requireReceipt, requireSignedFields }, fn, opts);
    }
    const authorization = await check({
      selector, receipt, ...(passesObservation(input) ? { observedAction } : {}), fieldOriginEvidence, consumptionMode: 'reserve', admissibilityProfile, reliancePacket: presentedPacket, admissibility, requireListed, requireReceipt, requireSignedFields,
    });
    if (!authorization.allow) {
      return { ok: false, status: authorization.status, body: authorization.challenge, authorization };
    }
    const receiptId = authorization.evidence?.receipt_id;
    // The tenant-scoped key check() reserved; commit/release must transition
    // that exact key. Fall back to the bare receipt id only for evidence
    // records produced before the composite keyspace existed.
    const consumptionKey = authorization.evidence?.consumption_key ?? receiptId;
    // Everything check() reserved, transitioned together. A key leaves the list
    // only once its transition succeeded, so a retry never repeats a commit.
    // A call that passed without a receipt reserved nothing. A receipt that
    // happened to travel with it was never verified and must not be used up.
    const heldKeys: string[] = authorization.reason === 'not_guarded' ? []
      : [consumptionKey, ...(authorization.evidence?.approval_consumption_keys ?? [])];
    const transitionHeld = async (transition: 'commit' | 'release', requireTrue: boolean) => {
      while (heldKeys.length > 0) {
        const moved = await consumption[transition]!(heldKeys[0]);
        if (requireTrue && moved !== true) return false;
        heldKeys.shift();
      }
      return true;
    };
    const runtimeCycleId = authorization._runtime_cycle_id;
    let entryVerdict = await providerEntryVerdict({ authorization, selector, observedAction, capability: null });
    const providerEntryEvidence = providerEntryGuard !== null
      ? entryVerdict.evidence ?? null
      : undefined;
    if (entryVerdict.ok && runtimeMonitor && runtimeCycleId) {
      const runtimeStart = runtimeMonitor.beginExecution(runtimeCycleId, authorization) as
        { ok: true } | { ok: false; reason: string; event: any };
      if (!runtimeStart.ok) {
        const error = new Error(`EMILIA Gate runtime monitor refused execution (${runtimeStart.reason})`) as Error & { code?: string };
        error.code = 'EMILIA_RUNTIME_MONITOR_REFUSED';
        const terminal = gateOutcomeError(error, {
          outcome: 'refused',
          reason: runtimeStart.reason,
          authorization,
          execution: null,
          result: { runtime_monitor: runtimeStart.event },
          providerEntryEvidence,
        });
        // Preserve the established runtime-monitor error code while adding the
        // structured terminal metadata required to retain guard evidence.
        terminal.code = error.code;
        throw terminal;
      }
    }
    // check() may await admissibility, reservation, and durable logging; the
    // entry guard may await another system and monitor setup may take time.
    // Recheck the original signed receipt after all integration callbacks.
    // No further callback or asynchronous work runs before fn() on acceptance.
    if (entryVerdict.ok) {
      const entryReceipt = providerEntryReceiptChecks.get(authorization)?.();
      if (entryReceipt && !entryReceipt.ok) {
        entryVerdict = {
          ok: false,
          reason: entryReceipt.reason === OBSERVED_ACTION_CHANGED
            ? OBSERVED_ACTION_CHANGED : `receipt_rejected:${entryReceipt.reason}`,
          status: RECEIPT_REQUIRED_STATUS,
          reservation: 'release',
          evidence: {
            receipt_revalidation: entryReceipt,
            provider_entry_guard: entryVerdict.evidence ?? null,
          },
        };
      }
    }
    if (!entryVerdict.ok) {
      // A missing disposition is uncertainty. Never restore one-time authority
      // unless the guard explicitly proves provider entry did not occur.
      const disposition = entryVerdict.reservation || 'hold';
      let transitionOk = disposition === 'hold';
      try {
        if (disposition === 'burn') transitionOk = await transitionHeld('commit', true);
        if (disposition === 'release') transitionOk = await transitionHeld('release', true);
      } catch { transitionOk = false; }
      const reason = transitionOk
        ? entryVerdict.reason || 'provider_entry_refused'
        : 'provider_entry_reservation_transition_indeterminate';
      const status = transitionOk ? (entryVerdict.status || 409) : 503;
      let refusalEvidence: any = null;
      try {
        refusalEvidence = await evidence.record({
          kind: 'provider_entry',
          at: new Date(typeof now === 'function' ? now() : now).toISOString(),
          authorizes_decision: authorization.evidence?.hash ?? null,
          action: authorization.action ?? null,
          receipt_id: receiptId ?? null,
          outcome: 'refused',
          reason,
          guard_evidence: entryVerdict.evidence ?? null,
          reservation_disposition: disposition,
          reservation_transition_ok: transitionOk,
        });
      } catch (error) {
        throw gateOutcomeError(error, {
          outcome: 'refused',
          reason: 'provider_entry_evidence_unavailable',
          authorization,
          execution: null,
          result: {
            reason,
            status,
            reservation_disposition: disposition,
            reservation_transition_ok: transitionOk,
          },
          providerEntryEvidence: entryVerdict.evidence ?? null,
        });
      }
      // beginExecution prepares the monitor before fn() is called. This branch
      // proves non-entry even if that preparation already completed; it is not
      // recovery from an attempted provider effect.
      runtimeMonitor?.providerEntryRefused?.(runtimeCycleId, { providerNotInvoked: true });
      const publicRefusalEvidence = refusalEvidence && typeof refusalEvidence === 'object'
        ? Object.fromEntries(
            Object.entries(refusalEvidence).filter(([field]) => field !== 'guard_evidence'),
          )
        : null;
      const refusal = {
        allow: false,
        status,
        reason,
        action: authorization.action ?? null,
        challenge: {
          rejected: {
            type: 'provider_entry',
            reason,
            receipt_id: receiptId ?? null,
          },
        },
        header: null,
        // Keep the full guard bundle in the internal evidence log and the
        // direct run result. Public refusal/guard surfaces receive only a
        // non-sensitive reference so framework error serialization cannot
        // disclose source status material.
        evidence: publicRefusalEvidence,
        prior_authorization: authorization.evidence?.hash ?? null,
      };
      return {
        ok: false,
        status,
        body: refusal.challenge,
        authorization: refusal,
        provider_entry_evidence: entryVerdict.evidence ?? null,
      };
    }
    let phase = 'reserved';
    let consumptionCommitted = false;
    let result: any = null;
    let execution: any = null;
    try {
      phase = 'effect_attempted';
      result = providerEntryEvidence !== undefined
        ? await fn(authorization, { providerEntryEvidence })
        : await fn(authorization);
      phase = 'effect_returned';
      runtimeMonitor?.effectReturned(runtimeCycleId);
      if (typeof consumption.commit === 'function') await transitionHeld('commit', false);
      consumptionCommitted = true;
      phase = 'consumed';
      runtimeMonitor?.consumptionCommitted(runtimeCycleId);
      if (opts.recordExecution === false) {
        runtimeMonitor?.executionSkipped(runtimeCycleId);
        return {
          ok: true,
          result,
          authorization,
          execution: null,
          packet: null,
          ...(providerEntryEvidence !== undefined
            ? { provider_entry_evidence: providerEntryEvidence }
            : {}),
        };
      }
      phase = 'recording_execution';
      execution = await recordExecution({
        authorization,
        outcome: 'executed',
        observedAction,
        ...(providerEntryEvidence !== undefined
          ? { detail: { provider_entry_evidence: providerEntryEvidence } }
          : {}),
      });
      runtimeMonitor?.executionRecorded(runtimeCycleId);
      phase = 'execution_recorded';
      const packet = await reliancePacket({ authorization, execution });
      return {
        ok: true,
        result,
        authorization,
        execution,
        packet,
        ...(providerEntryEvidence !== undefined
          ? { provider_entry_evidence: providerEntryEvidence }
          : {}),
      };
    } catch (e) {
      if (consumptionCommitted
          && ['consumed', 'recording_execution', 'execution_recorded'].includes(phase)) {
        throw gateOutcomeError(e, {
          outcome: 'executed',
          reason: execution ? 'reliance_packet_unavailable' : 'execution_evidence_unavailable',
          authorization,
          execution,
          result,
          providerEntryEvidence,
        });
      }
      if (runtimeMonitor && runtimeCycleId && (phase === 'effect_attempted' || phase === 'effect_returned')) {
        runtimeMonitor.effectFailed(runtimeCycleId);
      }
      // An exception after invoking fn() cannot establish that no external
      // effect occurred. Burn the approval if possible; if storage is down, the
      // ownership-fenced reservation remains and still blocks replay.
      let consumptionError: unknown = null;
      if (!consumptionCommitted && phase !== 'reserved' && typeof consumption.commit === 'function') {
        try {
          await transitionHeld('commit', false);
          consumptionCommitted = true;
          phase = 'consumed';
          runtimeMonitor?.consumptionCommitted(runtimeCycleId);
        } catch (commitError) {
          consumptionError = commitError;
        }
      }
      let indeterminateExecution: any = null;
      if (opts.recordExecution !== false && phase !== 'recording_execution') {
        try {
          indeterminateExecution = await recordExecution({
            authorization,
            outcome: 'indeterminate',
            // Exception text frequently contains provider payloads, record IDs,
            // or secrets. The caller still receives the original exception;
            // the portable evidence record carries only the closed outcome.
            detail: {
              code: 'effect_attempted_outcome_unknown',
              ...(providerEntryEvidence !== undefined
                ? { provider_entry_evidence: providerEntryEvidence }
                : {}),
            },
            observedAction,
          });
          const runtimeState = runtimeMonitor?.getState(runtimeCycleId);
          if (runtimeState && runtimeState.complete !== true) {
            runtimeMonitor?.executionRecorded(runtimeCycleId);
          }
        } catch (recordError) {
          if (!consumptionError) consumptionError = recordError;
        }
      }
      if (consumptionError && e && typeof e === 'object') {
        (e as Obj).consumption_error = String((consumptionError as Error)?.message ?? consumptionError);
      }
      throw gateOutcomeError(e, {
        outcome: 'indeterminate',
        reason: 'effect_attempted_outcome_unknown',
        authorization,
        execution: indeterminateExecution,
        providerEntryEvidence,
      });
    }
  }

  /**
   * Execute only a handler installed in a sealed trusted-startup registry.
   * The pinned Gate manifest selects the action and therefore the handler;
   * agent-carried action names cannot redirect execution. Parameter validation
   * finishes before any authority is reserved. The existing run() path remains
   * the sole reserve/provider-entry/commit state machine.
   */
  async function runRegistered({ selector = {}, receipt = null, observedAction = null, fieldOriginEvidence = null, admissibilityProfile = null, reliancePacket: presentedPacket = null, admissibility = null, capability = null, requireSignedFields = false }: {
    selector?: any; receipt?: any; observedAction?: any; fieldOriginEvidence?: any;
    admissibilityProfile?: any; reliancePacket?: any; admissibility?: any; capability?: any; requireSignedFields?: boolean;
  } = {}, protectedRegistry: unknown, opts: { recordExecution?: boolean } = {}) {
    let frozenSelector: any;
    // check() is not reached here, so these refusals are recorded on their own.
    const refused = async (action: string | null, reason: string) => {
      await recordEarlyRefusal({
        kind: 'decision',
        action,
        allow: false,
        status: 409,
        reason,
        selector: frozenSelector ?? selector,
        receipt_id: receipt?.payload?.receipt_id ?? null,
        subject: receipt?.payload?.subject ?? null,
      });
      return {
        ok: false,
        status: 409,
        reason,
        body: { rejected: { type: 'protected_action_registry', reason } },
        authorization: null,
      };
    };
    try {
      frozenSelector = snapshotProtectedActionValue(selector);
    } catch {
      return refused(null, 'protected_action_selector_invalid');
    }
    const requirement = resolveRequirement(frozenSelector);
    if (manifest && !requirement) {
      // The manifest selects the handler, so an unlisted action has none, whatever
      // `unlistedActions` says. check() records and words the refusal.
      const authorization = await check({ selector: frozenSelector, receipt, observedAction, consumptionMode: 'none', requireListed: true });
      return {
        ok: false,
        status: authorization.status,
        reason: authorization.reason,
        body: authorization.challenge,
        authorization,
      };
    }
    const action = requirement?.action_type ?? null;
    const prepared = prepareProtectedActionInvocation(protectedRegistry, action, observedAction);
    if (!prepared.ok) return refused(action, prepared.reason);
    return run({
      selector: frozenSelector,
      receipt,
      observedAction: prepared.parameters,
      fieldOriginEvidence,
      admissibilityProfile,
      reliancePacket: presentedPacket,
      admissibility,
      capability,
      // The handler is handed all of these parameters, so each of them has to be signed. With a
      // capability its signed scope decides, because the receipt cannot name each single spend.
      requireSignedFields: !capability || Boolean(requireSignedFields),
    }, (authorization) => prepared.handler(prepared.parameters, authorization), opts);
  }

  /**
   * Wrap any function so it runs only behind a passing gate check, and (unless
   * disabled) emits an execution receipt after it runs — the full firewall loop:
   * request -> check -> execute -> execution receipt. Framework-agnostic.
   */
  function guard(fn, opts: GateCallOpts = {}) {
    return async function guarded(...args) {
      // Guard providers may load the selector, receipt, or system-of-record
      // action asynchronously. Resolve each one before check() so a Promise
      // object can never be mistaken for a selector/receipt and accidentally
      // bypass the manifest's guarded action requirement.
      const selector = typeof opts.selector === 'function'
        ? await opts.selector(...args)
        : (opts.selector || {});
      const receipt = typeof opts.receipt === 'function'
        ? await opts.receipt(...args)
        : (opts.receipt ?? null);
      const observedAction = typeof opts.observedAction === 'function'
        ? await opts.observedAction(...args)
        : opts.observedAction;
      const fieldOriginEvidence = typeof opts.fieldOriginEvidence === 'function'
        ? await opts.fieldOriginEvidence(...args)
        : (opts.fieldOriginEvidence ?? null);
      const admissibilityProfile = typeof opts.admissibilityProfile === 'function'
        ? await opts.admissibilityProfile(...args)
        : (opts.admissibilityProfile ?? null);
      const presentedPacket = typeof opts.reliancePacket === 'function'
        ? await opts.reliancePacket(...args)
        : (opts.reliancePacket ?? opts.admissibility ?? null);
      const capability = typeof opts.capability === 'function'
        ? await opts.capability(...args)
        : (opts.capability ?? null);
      const out: GateRunResult = await run({
        selector, receipt, ...(passesObservation(opts) ? { observedAction } : {}), fieldOriginEvidence, admissibilityProfile, reliancePacket: presentedPacket, capability, requireListed: Boolean(opts.requireListed), requireReceipt: Boolean(opts.requireReceipt), requireSignedFields: Boolean(opts.requireSignedFields),
      }, () => fn(...args), { recordExecution: opts.recordExecution });
      if (!out.ok) {
        const refusal = out.refusal || out.authorization;
        const e = new Error(`EMILIA Gate refused (${refusalInWords(refusal)})`) as Error & { code?: string; gate?: any };
        e.code = 'EMILIA_RECEIPT_REQUIRED';
        e.gate = refusal;
        throw e;
      }
      return out.result;
    };
  }

  async function reliancePacket({ authorization, execution = null, binding = null, admissibility = null }: {
    authorization?: any; execution?: any; binding?: any; admissibility?: any;
  } = {}) {
    // The admissibility block rides on the authorization decision's evidence when
    // a reliance packet was presented at check() time; an explicit `admissibility`
    // arg overrides it. buildReliancePacket fails closed on a non-'admissible'
    // block, so a do_not_rely verdict can never be laundered into rely here.
    const adm = admissibility
      ?? authorization?.evidence?.admissibility
      ?? authorization?.admissibility
      ?? null;
    return buildReliancePacket({
      decision: authorization,
      execution,
      evidence,
      manifest,
      binding: binding || execution?.execution_binding || null,
      admissibility: adm,
    });
  }

  /** Retention classification over this gate's evidence log (hot/cold/expired/legal-hold). */
  function retention(opts = {}) {
    return classifyRetention(evidence.all(), opts);
  }
  /** The auditor/SIEM export manifest for this gate's evidence log. */
  function retentionExport(opts = {}) {
    return buildRetentionExport(evidence.all(), opts);
  }

  return {
    check, run, runRegistered, recordExecution, route, wrapRoute: route, middleware, guard, reliancePacket, evidence,
    store: consumption, capabilityStore, keyRegistry: registry, retention, retentionExport,
  };
}

export function createTrustedActionFirewall(opts: CreateGateOptions = {}) {
  const { manifest = createDefaultActionRiskManifest(), ...rest } = opts;
  return createGate({ ...rest, manifest });
}

/**
 * EG-1 conformance for an existing gate. The gate MUST have been built trusting
 * `harness.publicKey` (otherwise every valid receipt is rejected and the gate
 * cannot earn EG-1). Returns the EG-1 JSON report.
 * @param {object} [o]
 * @param {object} [o.gate]     an EMILIA Gate (createGate/createTrustedActionFirewall)
 * @param {object} [o.harness]  the harness whose key the gate trusts (createEg1Harness)
 * @param {object} [o.action] the high-risk action to exercise
 * @param {object} [o.selector] the manifest selector for that action
 */
export async function gateConformance({ gate, harness, action, selector = EG1_DEFAULT_SELECTOR }: {
  gate?: any; harness?: any; action?: any; selector?: any;
} = {}) {
  if (!gate || typeof gate.run !== 'function') {
    throw new Error('gateConformance requires a gate built trusting harness.publicKey');
  }
  if (!harness) throw new Error('gateConformance requires the harness whose key the gate trusts');
  const act = action || harness.action;
  const invoke = makeGateInvoke(gate, { selector, action: act });
  return runEg1({ invoke, harness, action: act });
}

/**
 * Self-certify the reference gate: build a default Consequence Firewall that
 * trusts a fresh EG-1 harness key, then run all eight checks. This is the
 * canonical "EMILIA Gate earns EG-1" proof — runnable as a CLI (`eg1.mjs`),
 * shown on /gate, and the template an adopter copies for their integration.
 * @param {{now?: any}} [o]
 */
export async function gateConformanceSelfTest({ now }: { now?: any } = {}) {
  const harness = createEg1Harness({ now });
  const gate = createTrustedActionFirewall({
    trustedKeys: [harness.publicKey], approverKeys: harness.approverKeys,
    rpId: harness.rpId, allowedOrigins: harness.allowedOrigins,
    now, allowEphemeralStore: true,
  });
  return gateConformance({ gate, harness });
}

/**
 * CF-1 (Consequence Firewall) conformance for an existing gate. Runs the eight
 * EG-1 runtime checks plus the three CF-1 category checks: the action is
 * declared consequential by the manifest, a gate pinned to the WRONG issuer key
 * refuses a valid receipt, and the allowed run emits offline-verifiable reliance
 * evidence. The `gate` MUST trust `harness.publicKey`; `wrongGate` MUST trust a
 * DIFFERENT key (otherwise wrong_authority_refused cannot be demonstrated).
 * @param {object} [o]
 * @param {object} [o.gate]       an EMILIA Gate trusting harness.publicKey
 * @param {object} [o.wrongGate] a sibling gate trusting a different (wrong) key
 * @param {object} [o.harness]    from createEg1Harness()
 * @param {object} [o.manifest] the action-risk manifest (to resolve the requirement)
 * @param {object} [o.selector] the manifest selector for the action
 * @param {object} [o.action]   the high-risk action to exercise
 */
export async function cf1Conformance({ gate, wrongGate, harness, manifest = null, selector = EG1_DEFAULT_SELECTOR, action }: {
  gate?: any; wrongGate?: any; harness?: any; manifest?: any; selector?: any; action?: any;
} = {}) {
  if (!gate || typeof gate.run !== 'function') throw new Error('cf1Conformance requires a gate built trusting harness.publicKey');
  if (!harness) throw new Error('cf1Conformance requires the harness whose key the gate trusts');
  const act = action || harness.action;
  const invoke = makeGateInvoke(gate, { selector, action: act });
  const wrongInvoke = (wrongGate && typeof wrongGate.run === 'function')
    ? makeGateInvoke(wrongGate, { selector, action: act }) : undefined;
  const requirement = manifest ? (findActionRequirement(manifest, selector) ?? undefined) : undefined;
  return runCf1({ invoke, wrongInvoke, harness, action: act, requirement });
}

/**
 * Self-certify the reference gate against CF-1: a default Trusted Action
 * Firewall trusting a fresh harness key, a sibling firewall trusting a DIFFERENT
 * key (for wrong_authority_refused), and the default action-risk manifest (for
 * consequential_action_declared). The canonical "reference gate earns CF-1"
 * proof — runnable as a CLI (`cf1.mjs`).
 * @param {{now?: any}} [o]
 */
export async function cf1ConformanceSelfTest({ now }: { now?: any } = {}) {
  const harness = createEg1Harness({ now });
  const manifest = createDefaultActionRiskManifest();
  const gate = createTrustedActionFirewall({
    trustedKeys: [harness.publicKey], approverKeys: harness.approverKeys,
    rpId: harness.rpId, allowedOrigins: harness.allowedOrigins,
    now, allowEphemeralStore: true,
  });
  const wrongHarness = createEg1Harness({ now });
  const wrongGate = createTrustedActionFirewall({
    trustedKeys: [wrongHarness.publicKey], approverKeys: wrongHarness.approverKeys,
    rpId: wrongHarness.rpId, allowedOrigins: wrongHarness.allowedOrigins,
    now, allowEphemeralStore: true,
  });
  return cf1Conformance({ gate, wrongGate, harness, manifest, selector: EG1_DEFAULT_SELECTOR, action: harness.action });
}

export default {
  createGate,
  createTrustedActionFirewall,
  runBreakGlass,
  receiptAssuranceTier,
  businessAuthorizationRequirement,
  verifyBusinessAuthorization,
  verifyAdmissibilityAgainstPinnedProfile,
  ADMISSIBILITY_VERDICTS,
  MemoryConsumptionStore,
  createEvidenceLog,
  createAtomicEvidenceLog,
  createMemoryAtomicEvidenceBackend,
  ASSURANCE_TIERS,
  DEFAULT_GATE_MANIFEST,
  HIGH_RISK_ACTION_PACKS,
  gateConformance,
  gateConformanceSelfTest,
  cf1Conformance,
  cf1ConformanceSelfTest,
  CF1_VERSION,
  CF1_CHECKS,
  runCf1,
  createEg1Harness,
  runEg1,
  createKeyRegistry,
  asKeyRegistry,
  classifyRetention,
  buildRetentionExport,
  createDefaultActionControlManifest,
  findActionControl,
  resolveActionControl,
  validateActionControlManifest,
  createRuntimeMonitor,
  RUNTIME_MONITOR_VERSION,
  RUNTIME_MONITOR_MODES,
  RUNTIME_INVARIANTS,
  FORMAL_RUNTIME_BRIDGE_VERSION,
  FORMAL_RUNTIME_SPEC,
  FORMAL_RUNTIME_CONFIG,
  FORMAL_RUNTIME_INVARIANT_MAP,
  CAPABILITY_RECEIPT_VERSION,
  CAPABILITY_STATE_VERSION,
  CAPABILITY_SHARE_VERSION,
  CAPABILITY_SCOPE_PROFILE,
  CAPABILITY_CAID_SCOPE_PROFILE,
  CAPABILITY_ALLOWANCE_SCOPE_PROFILE,
  CAPABILITY_REVOCATION_MODES,
  CAPABILITY_ALLOWANCE_STATUS_TABLE,
  CAPABILITY_STATE_DDL,
  CAPABILITY_SQL,
  capabilityBaseReceiptDigest,
  capabilityActionDigest,
  verifyCapabilityScope,
  mintCapabilityReceipt,
  verifyCapabilityReceipt,
  splitCapabilitySecret,
  reconstructCapabilitySecret,
  createMemoryCapabilityStore,
  createPostgresCapabilityStore,
  isSecureCapabilityStore,
  executeWithCapability,
  executeWithThreshold,
  reconcileCapabilityOperation,
  ZK_RANGE_RECEIPT_VERSION,
  ZK_RANGE_SCHEME,
  ZK_RANGE_BACKEND_PACKAGE,
  deriveZkRangeBases,
  loadBulletproofBackend,
  mintZkRangeReceipt,
  verifyZkRangeReceipt,
};
