// SPDX-License-Identifier: Apache-2.0
/**
 * Derive and reconcile two independently signed, privacy-minimized action
 * populations. The runner proves only what the supplied signed populations
 * contain; it never self-proves source-system completeness.
 *
 * Schema family v2 (EP-COVERAGE-SOURCE-INVENTORY-v2, EP-COVERAGE-POPULATION-v2,
 * EP-COVERAGE-RECONCILIATION-REPORT-v2) changes, relative to v1:
 *
 * 1. The bin previously named `receipt_without_effect` is now
 *    `receipted_without_observation`. The runner only establishes that a
 *    receipt has no matching record in the supplied source population; it
 *    does not establish that no effect occurred. The old name claimed more
 *    than the code proves.
 * 2. Every `excluded` and `exception` record carries a
 *    `classification_rule_id` naming the rule, under the pinned mapping
 *    profile, that produced the classification. The field rides inside the
 *    record and is therefore covered by the signed population root. A record
 *    whose rule id is missing, unknown, or bound to a different
 *    classification is reclassified to the system-side indeterminate bin
 *    (`system_indeterminate`); an unresolvable rule never widens an
 *    exclusion.
 * 3. Emitted bin counts are asserted to sum back to the signed record counts
 *    of BOTH populations before any report is emitted (see
 *    `assertCoveragePopulationConservation`).
 *
 * EP-COVERAGE-RECONCILIATION-REPORT-v3 and EP-COVERAGE-POPULATION-v3 change what a
 * repeat and a late approval do, relative to v2:
 *
 * 1. An exact action matches at most once. Two effects of one action no longer refuse
 *    the whole population: the second one is reported as an effect without a receipt
 *    (`repeated_effect`). Listing the receipt twice covers nothing more.
 * 2. A record may say when it happened: `occurred_at` for an effect, `approved_at` for
 *    a receipt. An approval that came after the effect does not match it
 *    (`approved_after_effect`).
 * 3. A match says in `approval_order` whether the approval came first, or only within the clock
 *    allowance, and the report counts those where nobody can tell. Without times a match shows
 *    only that both records exist.
 *
 * A population without repeats and times keeps its v2 root, so inventories signed
 * before this change still verify.
 */
import {
  RISK_CAID,
  RISK_DIGEST,
  riskClone,
  riskDigest,
  riskExact,
  riskFreeze,
  riskIdentifier,
  riskInstant,
  riskRecord,
  signRiskBody,
  verifyRiskBody,
  signRiskBodyV2,
  verifyRiskBodyV2,
  type RiskRecord,
  type TrustedRiskKeys,
  type TrustedRiskKeysV2,
  type RiskHybridSigner,
  type RiskV2Options,
} from './reliance-risk-crypto.js';
import {
  COVERAGE_RECONCILIATION_ATTESTATION_VERSION,
  COVERAGE_RECONCILIATION_ATTESTATION_V3_VERSION,
  signCoverageReconciliationAttestation,
  signCoverageReconciliationAttestationV3,
} from './coverage-reconciliation-attestation.js';

export const COVERAGE_SOURCE_INVENTORY_VERSION = 'EP-COVERAGE-SOURCE-INVENTORY-v2';
export const COVERAGE_POPULATION_VERSION = 'EP-COVERAGE-POPULATION-v2';
/** The root of a population that repeats an action or says when its records happened. */
export const COVERAGE_POPULATION_V3_VERSION = 'EP-COVERAGE-POPULATION-v3';
export const COVERAGE_RECONCILIATION_REPORT_VERSION = 'EP-COVERAGE-RECONCILIATION-REPORT-v3';
/** Reports from before repeats and times. They can still be bound to their attestation. */
export const COVERAGE_RECONCILIATION_REPORT_V2_VERSION = 'EP-COVERAGE-RECONCILIATION-REPORT-v2';
const BINDABLE_REPORT_VERSIONS: ReadonlySet<unknown> = new Set([
  COVERAGE_RECONCILIATION_REPORT_VERSION, COVERAGE_RECONCILIATION_REPORT_V2_VERSION,
]);
/** How far the clocks of the two sources may differ. The default covers a source that keeps whole seconds. */
export const COVERAGE_DEFAULT_CLOCK_SKEW_MS = 1_000;
export const COVERAGE_MAX_CLOCK_SKEW_MS = 300_000;
export const COVERAGE_SOURCE_CLAIM_BOUNDARY = 'signed_root_of_supplied_minimized_records_not_source_completeness';
export const COVERAGE_REPORT_CLAIM_BOUNDARY = 'deterministic_join_of_two_verified_supplied_populations_not_source_completeness';

/**
 * Compiled-in classification-rule registry, version 1.
 *
 * Each `excluded` or `exception` record names the rule that produced its
 * classification via `classification_rule_id`. Ids are stable and versioned;
 * a semantic change to a rule requires a new id, never a redefinition. When
 * declared mapping-profile documents ship, the rules a pinned mapping profile
 * declares replace this compiled-in registry for populations under that
 * profile; until then the pinned `mapping_profile_digest` pins the source
 * mapping and this registry is the resolution set for rule ids.
 */
export const COVERAGE_CLASSIFICATION_RULE_REGISTRY_VERSION = 'EP-COVERAGE-CLASSIFICATION-RULES-v1';
export const COVERAGE_CLASSIFICATION_RULES: Readonly<Record<string, { classification: 'excluded' | 'exception'; summary: string }>> = riskFreeze({
  'ep:coverage:excluded:out-of-scope-action-class:1': {
    classification: 'excluded',
    summary: 'Action class is outside the receipt-required scope declared by the pinned mapping profile.',
  },
  'ep:coverage:excluded:pre-gate-backfill:1': {
    classification: 'excluded',
    summary: 'Record predates the first Gate enforcement date declared by the pinned mapping profile.',
  },
  'ep:coverage:exception:declared-emergency-override:1': {
    classification: 'exception',
    summary: 'Source-declared emergency override executed outside the Gate under a documented procedure.',
  },
  'ep:coverage:exception:source-migration-window:1': {
    classification: 'exception',
    summary: 'Source-declared migration or cutover window during which Gate mediation was suspended.',
  },
});

/**
 * A rule id resolves when it names a registry rule bound to the exact
 * classification the record carries. Anything else (missing id, unknown id,
 * or an id bound to the other classification) does not resolve, and the
 * record is reclassified to `system_indeterminate` by the runner.
 */
export function resolveCoverageClassificationRule(
  classification: 'excluded' | 'exception',
  ruleId: unknown,
): boolean {
  return typeof ruleId === 'string'
    && Object.hasOwn(COVERAGE_CLASSIFICATION_RULES, ruleId)
    && COVERAGE_CLASSIFICATION_RULES[ruleId].classification === classification;
}

const MAX_RECORDS = 50_000;
const RECORD_KEYS = ['record_id', 'caid', 'action_digest', 'classification'] as const;
/** When a record happened, by side. Each is lawful on its own side alone. */
const TIME_KEY = { system_of_record: 'occurred_at', receipt_population: 'approved_at' } as const;
const PERIOD_KEYS = ['start', 'end'] as const;
const SOURCE_BODY_KEYS = [
  '@version', 'inventory_id', 'inventory_kind', 'source_system_id',
  'source_operator_id', 'period', 'record_count', 'population_root',
  'mapping_profile_digest', 'issued_at', 'expires_at', 'claim_boundary',
] as const;
const SYSTEM_CLASSIFICATIONS = new Set(['effect', 'excluded', 'exception']);
const RECEIPT_CLASSIFICATIONS = new Set(['receipt', 'indeterminate']);
const RULE_BEARING_CLASSIFICATIONS = new Set(['excluded', 'exception']);
const INVENTORY_KINDS = new Set(['system_of_record', 'receipt_population']);

export type CoverageInventoryKind = 'system_of_record' | 'receipt_population';
export type CoverageRecordClassification = 'effect' | 'excluded' | 'exception' | 'receipt' | 'indeterminate';

export interface CoveragePopulationRecord {
  record_id: string;
  caid: string;
  action_digest: string;
  classification: CoverageRecordClassification;
  /**
   * Required to sustain an `excluded` or `exception` classification and
   * forbidden on every other classification. It is part of the record, so it
   * is covered by the signed population root. A missing or unresolvable rule
   * id demotes the record to `system_indeterminate`; it never refuses the
   * population and never widens an exclusion.
   */
  classification_rule_id?: string;
  /** System of record only: when, by that source, the effect took place. RFC 3339 in UTC. */
  occurred_at?: string;
  /** Receipt population only: when the last approval that the receipt needed was given. RFC 3339 in UTC. */
  approved_at?: string;
}

export interface CoverageSourceInventoryInput {
  inventory_id: string;
  inventory_kind: CoverageInventoryKind;
  source_system_id: string;
  source_operator_id: string;
  period: { start: string; end: string };
  mapping_profile_digest: string;
  issued_at: string;
  expires_at: string;
}

export interface CoverageSourcePin {
  source_system_id: string;
  mapping_profile_digest: string;
  source_operator_id?: string;
}

export interface CoverageRunnerOptions {
  trusted_keys: TrustedRiskKeys;
  now: string | number;
  system_of_record_pin: CoverageSourcePin;
  receipt_population_pin: CoverageSourcePin;
  require_independent_source_issuers?: boolean;
  /** How much earlier than its approval an effect may be dated, from 0 to 300000. The report states it. */
  max_clock_skew_ms?: number;
}

export interface CoverageReconciliationJoins {
  matched: number;
  effect_without_receipt: number;
  receipted_without_observation: number;
  indeterminate: number;
  system_indeterminate: number;
  excluded: number;
  exception: number;
}

function textOrder(left: string, right: string): number {
  return Buffer.compare(Buffer.from(left, 'utf8'), Buffer.from(right, 'utf8'));
}

function period(value: unknown): value is { start: string; end: string } {
  if (!riskExact(value, PERIOD_KEYS)) return false;
  const start = riskInstant(value.start);
  const end = riskInstant(value.end);
  return Number.isFinite(start) && Number.isFinite(end) && end > start;
}

function samePeriod(left: RiskRecord, right: RiskRecord): boolean {
  return left.start === right.start && left.end === right.end;
}

function allowedClassification(kind: CoverageInventoryKind, classification: unknown): classification is CoverageRecordClassification {
  return typeof classification === 'string'
    && (kind === 'system_of_record'
      ? SYSTEM_CLASSIFICATIONS.has(classification)
      : RECEIPT_CLASSIFICATIONS.has(classification));
}

function recordShapeValid(kind: CoverageInventoryKind, record: unknown): record is RiskRecord {
  if (!riskRecord(record)) return false;
  const keys: string[] = [...RECORD_KEYS];
  // `classification_rule_id` is only a lawful key on the rule-bearing system-side
  // classifications, and a time only on its own side. Any other key fails the exact check.
  if (Object.hasOwn(record, 'classification_rule_id') && RULE_BEARING_CLASSIFICATIONS.has(record.classification)) {
    if (!riskIdentifier(record.classification_rule_id)) return false;
    keys.push('classification_rule_id');
  }
  if (Object.hasOwn(record, TIME_KEY[kind])) {
    if (!Number.isFinite(riskInstant(record[TIME_KEY[kind]]))) return false;
    keys.push(TIME_KEY[kind]);
  }
  return riskExact(record, keys);
}

function joinKey(record: CoveragePopulationRecord): string {
  return `${record.caid}\0${record.action_digest}`;
}

function normalizeRecords(
  kind: CoverageInventoryKind,
  records: readonly CoveragePopulationRecord[],
): CoveragePopulationRecord[] {
  if (!Array.isArray(records) || records.length > MAX_RECORDS) {
    throw new TypeError('coverage population exceeds the record limit');
  }
  const normalized = records.map((record) => {
    if (!recordShapeValid(kind, record)
        || !riskIdentifier(record.record_id)
        || !RISK_CAID.test(record.caid)
        || !RISK_DIGEST.test(record.action_digest)
        || !allowedClassification(kind, record.classification)) {
      throw new TypeError('coverage population record is invalid');
    }
    return riskClone(record) as CoveragePopulationRecord;
  }).sort((left, right) => textOrder(left.record_id, right.record_id));

  const recordIds = new Set<string>();
  const caidToDigest = new Map<string, string>();
  const digestToCaid = new Map<string, string>();
  for (const record of normalized) {
    if (recordIds.has(record.record_id)) throw new TypeError('coverage population contains a duplicate record id');
    recordIds.add(record.record_id);
    const digest = caidToDigest.get(record.caid);
    if (digest !== undefined && digest !== record.action_digest) {
      throw new TypeError('one CAID maps to a different action digest');
    }
    caidToDigest.set(record.caid, record.action_digest);
    const caid = digestToCaid.get(record.action_digest);
    if (caid !== undefined && caid !== record.caid) {
      throw new TypeError('one action digest maps to a different CAID');
    }
    digestToCaid.set(record.action_digest, record.caid);
  }
  return normalized;
}

export function coveragePopulationRoot(
  kind: CoverageInventoryKind,
  records: readonly CoveragePopulationRecord[],
): string {
  if (!INVENTORY_KINDS.has(kind)) throw new TypeError('coverage population kind is invalid');
  const normalized = normalizeRecords(kind, records);
  // What v2 could express keeps its v2 root. Only a repeat or a time needs the newer rules.
  const needsV3 = new Set(normalized.map(joinKey)).size < normalized.length
    || normalized.some((record) => Object.hasOwn(record, TIME_KEY[kind]));
  return riskDigest({
    '@version': needsV3 ? COVERAGE_POPULATION_V3_VERSION : COVERAGE_POPULATION_VERSION,
    inventory_kind: kind,
    records: normalized,
  });
}

/**
 * Population conservation: every supplied record must land in exactly one
 * emitted bin, and the emitted bin counts must sum back to the SIGNED record
 * counts of both populations.
 *
 *   system_of_record.record_count ==
 *     matched + effect_without_receipt + excluded + exception
 *     + system_indeterminate
 *
 *   receipt_population.record_count ==
 *     matched + receipted_without_observation + indeterminate
 *
 * `excluded`, `exception`, and `system_indeterminate` are system-side-only
 * bins; `indeterminate` (source-declared) and `receipted_without_observation`
 * are receipt-side-only bins; `matched` consumes one record from each side.
 * On violation this refuses with `population_conservation_violation:<side>`
 * instead of emitting a report. The runner calls this on every run; it is
 * exported so the refusal path stays directly testable, since the runner's
 * own verified-input path only reaches it with conserving sums.
 */
export function assertCoveragePopulationConservation(
  joins: CoverageReconciliationJoins,
  counts: { system_record_count: number; receipt_record_count: number },
): void {
  const systemSum = joins.matched + joins.effect_without_receipt
    + joins.excluded + joins.exception + joins.system_indeterminate;
  if (systemSum !== counts.system_record_count) {
    throw new TypeError('population_conservation_violation:system');
  }
  const receiptSum = joins.matched + joins.receipted_without_observation + joins.indeterminate;
  if (receiptSum !== counts.receipt_record_count) {
    throw new TypeError('population_conservation_violation:receipt');
  }
}

/**
 * Verify only the digest binding between a report and an attestation envelope.
 * Callers MUST separately verify the attestation signature and relying-party
 * context with `verifyCoverageReconciliationAttestation`.
 */
export function verifyCoverageReconciliationReportBinding(
  report: unknown,
  attestation: unknown,
) {
  if (!riskRecord(report) || !BINDABLE_REPORT_VERSIONS.has(report['@version'])) {
    return { accepted: false, reason: 'coverage_report_invalid', report_hash: null };
  }
  if (!riskRecord(attestation)
      || attestation['@version'] !== COVERAGE_RECONCILIATION_ATTESTATION_VERSION
      || !RISK_DIGEST.test(attestation.coverage_report_hash)) {
    return { accepted: false, reason: 'coverage_attestation_invalid', report_hash: null };
  }
  let reportHash: string;
  try {
    reportHash = riskDigest(report);
  } catch {
    return { accepted: false, reason: 'coverage_report_invalid', report_hash: null };
  }
  if (reportHash !== attestation.coverage_report_hash) {
    return { accepted: false, reason: 'coverage_report_hash_mismatch', report_hash: reportHash };
  }
  return { accepted: true, reason: null, report_hash: reportHash };
}

function validateSourceBody(
  value: unknown,
  expectedVersion: string = COVERAGE_SOURCE_INVENTORY_VERSION,
): asserts value is RiskRecord {
  if (!riskExact(value, SOURCE_BODY_KEYS)
      || value['@version'] !== expectedVersion
      || !riskIdentifier(value.inventory_id)
      || !INVENTORY_KINDS.has(value.inventory_kind)
      || !riskIdentifier(value.source_system_id)
      || !riskIdentifier(value.source_operator_id)
      || !period(value.period)
      || !Number.isSafeInteger(value.record_count)
      || value.record_count < 0
      || value.record_count > MAX_RECORDS
      || !RISK_DIGEST.test(value.population_root)
      || !RISK_DIGEST.test(value.mapping_profile_digest)
      || value.claim_boundary !== COVERAGE_SOURCE_CLAIM_BOUNDARY) {
    throw new TypeError('coverage source inventory shape is invalid');
  }
  const issued = riskInstant(value.issued_at);
  const expires = riskInstant(value.expires_at);
  if (!Number.isFinite(issued) || !Number.isFinite(expires)
      || issued < riskInstant(value.period.end) || expires <= issued) {
    throw new TypeError('coverage source inventory validity window is invalid');
  }
}

export function signCoverageSourceInventory(
  input: CoverageSourceInventoryInput,
  records: readonly CoveragePopulationRecord[],
  signer: { issuer_id: string; key_id: string; private_key: any },
): RiskRecord {
  const normalized = normalizeRecords(input.inventory_kind, records);
  const body: RiskRecord = {
    '@version': COVERAGE_SOURCE_INVENTORY_VERSION,
    ...riskClone(input),
    record_count: normalized.length,
    population_root: coveragePopulationRoot(input.inventory_kind, normalized),
    claim_boundary: COVERAGE_SOURCE_CLAIM_BOUNDARY,
  };
  validateSourceBody(body);
  if (signer.issuer_id !== body.source_operator_id) {
    throw new TypeError('coverage source inventory issuer must be the source operator');
  }
  return signRiskBody(COVERAGE_SOURCE_INVENTORY_VERSION, body, signer);
}

export function verifyCoverageSourceInventory(
  artifact: unknown,
  records: readonly CoveragePopulationRecord[],
  options: {
    trusted_keys?: TrustedRiskKeys;
    now?: string | number;
    expected_inventory_kind?: CoverageInventoryKind;
    expected_source_system_id?: string;
    expected_mapping_profile_digest?: string;
    expected_source_operator_id?: string;
  } = {},
) {
  const refuse = (reason: string, verified = false, inventoryDigest: string | null = null) => ({
    accepted: false,
    verified,
    reason,
    inventory_digest: inventoryDigest,
    claim_boundary: COVERAGE_SOURCE_CLAIM_BOUNDARY,
  });
  const signed = verifyRiskBody(artifact, COVERAGE_SOURCE_INVENTORY_VERSION, options.trusted_keys);
  if (!signed.valid || !signed.body) return refuse(signed.reason ?? 'inventory_invalid');
  const { issuer, ...payload } = signed.body;
  if (issuer.id !== payload.source_operator_id) {
    return refuse('source_operator_issuer_mismatch', true, signed.artifact_digest);
  }
  try {
    validateSourceBody(payload);
  } catch {
    return refuse('inventory_schema_invalid', true, signed.artifact_digest);
  }
  if (options.expected_inventory_kind === undefined
      || options.expected_source_system_id === undefined
      || options.expected_mapping_profile_digest === undefined) {
    return refuse('context_binding_required', true, signed.artifact_digest);
  }
  if (payload.inventory_kind !== options.expected_inventory_kind) {
    return refuse('inventory_kind_mismatch', true, signed.artifact_digest);
  }
  if (payload.source_system_id !== options.expected_source_system_id) {
    return refuse('source_system_mismatch', true, signed.artifact_digest);
  }
  if (payload.mapping_profile_digest !== options.expected_mapping_profile_digest) {
    return refuse('mapping_profile_mismatch', true, signed.artifact_digest);
  }
  if (options.expected_source_operator_id !== undefined
      && payload.source_operator_id !== options.expected_source_operator_id) {
    return refuse('source_operator_mismatch', true, signed.artifact_digest);
  }
  const now = options.now === undefined
    ? Date.now()
    : (typeof options.now === 'string' ? Date.parse(options.now) : Number(options.now));
  if (!Number.isFinite(now)) return refuse('verification_time_invalid', true, signed.artifact_digest);
  if (now < riskInstant(payload.issued_at)) return refuse('inventory_not_yet_issued', true, signed.artifact_digest);
  if (now >= riskInstant(payload.expires_at)) return refuse('inventory_expired', true, signed.artifact_digest);
  let root: string;
  try {
    root = coveragePopulationRoot(payload.inventory_kind, records);
  } catch {
    return refuse('population_invalid', true, signed.artifact_digest);
  }
  if (records.length !== payload.record_count) {
    return refuse('population_count_mismatch', true, signed.artifact_digest);
  }
  if (root !== payload.population_root) {
    return refuse('population_root_mismatch', true, signed.artifact_digest);
  }
  return {
    accepted: true,
    verified: true,
    reason: null,
    inventory_digest: signed.artifact_digest,
    body: riskFreeze(riskClone(payload)),
    claim_boundary: COVERAGE_SOURCE_CLAIM_BOUNDARY,
  };
}

function assertCrossPopulationIdentity(
  systemRecords: CoveragePopulationRecord[],
  receiptRecords: CoveragePopulationRecord[],
): void {
  const caids = new Map<string, string>();
  const digests = new Map<string, string>();
  for (const record of [...systemRecords, ...receiptRecords]) {
    const existingDigest = caids.get(record.caid);
    if (existingDigest !== undefined && existingDigest !== record.action_digest) {
      throw new TypeError('one CAID maps to a different action digest across populations');
    }
    caids.set(record.caid, record.action_digest);
    const existingCaid = digests.get(record.action_digest);
    if (existingCaid !== undefined && existingCaid !== record.caid) {
      throw new TypeError('one action digest maps to a different CAID across populations');
    }
    digests.set(record.action_digest, record.caid);
  }
}

function requiredPin(pin: unknown): asserts pin is CoverageSourcePin {
  if (!riskRecord(pin)
      || !riskIdentifier(pin.source_system_id)
      || !RISK_DIGEST.test(pin.mapping_profile_digest)
      || (pin.source_operator_id !== undefined && !riskIdentifier(pin.source_operator_id))) {
    throw new TypeError('coverage source pin is invalid');
  }
}

function clockSkew(value: unknown): number {
  if (value === undefined) return COVERAGE_DEFAULT_CLOCK_SKEW_MS;
  if (!Number.isSafeInteger(value) || Number(value) < 0 || Number(value) > COVERAGE_MAX_CLOCK_SKEW_MS) {
    throw new TypeError(`max_clock_skew_ms must be a whole number from 0 to ${COVERAGE_MAX_CLOCK_SKEW_MS}`);
  }
  return Number(value);
}

/**
 * Why an effect has no receipt, or a receipt no effect. The ordinary case, that the other side
 * lists nothing for the action, has no reason on the record. It is the most frequent one, and a
 * longer record would lower the number that fits into a report.
 */
type Unmatched = {
  reason: 'repeated_effect' | 'repeated_receipt' | 'approved_after_effect' | 'not_classified_as_effect';
  related_record_id: string;
};
type MatchOrder = 'before_effect' | 'within_clock_skew' | 'not_established';

/** The clock allowance, and the period that both signed inventories cover, in milliseconds. */
interface TimeFrame {
  maxClockSkewMs: number;
  periodStart: number;
  periodEnd: number;
}

/** A time in milliseconds, or null when the record does not say. */
const instantOf = (time: string | undefined): number | null => (time === undefined ? null : riskInstant(time));

/** Earliest first and undated last. Records arrive sorted by id, and the sort is stable. */
function byTime(records: readonly CoveragePopulationRecord[], key: 'occurred_at' | 'approved_at'): CoveragePopulationRecord[] {
  return [...records].sort((left, right) => (instantOf(left[key]) ?? Infinity) - (instantOf(right[key]) ?? Infinity) || 0);
}

/**
 * Settle all records of one exact action. It matches at most once: a receipt approves one effect,
 * and a second receipt for the very same action does not make a second effect an approved one.
 *
 * The first effect after the earliest approval is the approved one. Where there is none, a record
 * without a time is matched, because nobody can say that it is late. But a receipt without a time
 * counts only when no receipt of the action has one: it never covers for an approval that is known
 * to be late. Everything else is left over, with the reason and the record it relates to.
 */
function settleAction(
  effects: readonly CoveragePopulationRecord[],
  receipts: readonly CoveragePopulationRecord[],
  frame: TimeFrame,
) {
  const dated = byTime(effects, 'occurred_at');
  const receipt = byTime(receipts, 'approved_at')[0]!;
  const approved = instantOf(receipt.approved_at);
  const afterApproval = (effect: CoveragePopulationRecord) => approved !== null
    && effect.occurred_at !== undefined && approved <= riskInstant(effect.occurred_at) + frame.maxClockSkewMs;
  const effect = dated.find(afterApproval)
    ?? (approved === null ? dated[0]! : dated.find((record) => record.occurred_at === undefined));

  /** An effect dated outside the signed period shows no order. It never excuses a late approval. */
  const orderOf = (occurred: number | null): MatchOrder => {
    if (approved === null || occurred === null
        || occurred < frame.periodStart || occurred >= frame.periodEnd) return 'not_established';
    return approved <= occurred ? 'before_effect' : 'within_clock_skew';
  };
  const unmatchedEffects = new Map<string, Unmatched>();
  for (const record of effects) {
    if (record === effect) continue;
    const late = approved !== null && record.occurred_at !== undefined && !afterApproval(record);
    unmatchedEffects.set(record.record_id, late || !effect
      ? { reason: 'approved_after_effect', related_record_id: receipt.record_id }
      : { reason: 'repeated_effect', related_record_id: effect.record_id });
  }
  const unmatchedReceipts = new Map<string, Unmatched>();
  for (const record of receipts) {
    if (effect && record === receipt) continue;
    unmatchedReceipts.set(record.record_id, effect
      ? { reason: 'repeated_receipt', related_record_id: receipt.record_id }
      : { reason: 'approved_after_effect', related_record_id: dated[0]!.record_id });
  }
  return {
    match: effect ? { effect, receipt, order: orderOf(instantOf(effect.occurred_at)) } : null,
    unmatchedEffects,
    unmatchedReceipts,
  };
}

/**
 * Join two verified populations by exact action. Every record lands in exactly one bin, in the
 * order of its record id. Both runners use this one function.
 */
function joinCoveragePopulations(
  systemRecords: readonly CoveragePopulationRecord[],
  receiptRecords: readonly CoveragePopulationRecord[],
  frame: TimeFrame,
) {
  const group = (records: readonly CoveragePopulationRecord[]) => {
    const groups = new Map<string, CoveragePopulationRecord[]>();
    for (const record of records) {
      const known = groups.get(joinKey(record));
      if (known) known.push(record); else groups.set(joinKey(record), [record]);
    }
    return groups;
  };
  const effects = group(systemRecords.filter((record) => record.classification === 'effect'));
  const receipts = group(receiptRecords.filter((record) => record.classification === 'receipt'));
  const firstListed = new Map<string, CoveragePopulationRecord>();
  const conflicting = new Set<string>();
  for (const record of systemRecords) {
    const key = joinKey(record);
    const known = firstListed.get(key);
    if (!known) firstListed.set(key, record);
    else if (known.classification !== record.classification) conflicting.add(key);
  }

  const matches = new Map<string, { receipt: CoveragePopulationRecord; order: MatchOrder }>();
  const effectReasons = new Map<string, Unmatched>();
  const receiptReasons = new Map<string, Unmatched>();
  for (const [key, approvals] of receipts) {
    const same = effects.get(key);
    const listed = firstListed.get(key);
    if (same) {
      const settled = settleAction(same, approvals, frame);
      if (settled.match) matches.set(settled.match.effect.record_id, settled.match);
      for (const [id, why] of settled.unmatchedEffects) effectReasons.set(id, why);
      for (const [id, why] of settled.unmatchedReceipts) receiptReasons.set(id, why);
    } else if (listed) {
      for (const { record_id: id } of approvals) {
        receiptReasons.set(id, { reason: 'not_classified_as_effect', related_record_id: listed.record_id });
      }
    }
  }

  const matched: RiskRecord[] = [];
  const effectWithoutReceipt: RiskRecord[] = [];
  const excluded: CoveragePopulationRecord[] = [];
  const exception: CoveragePopulationRecord[] = [];
  const systemIndeterminate: RiskRecord[] = [];
  for (const record of systemRecords) {
    if (record.classification === 'excluded' || record.classification === 'exception') {
      // The classification stands only when its rule id resolves under the
      // compiled-in registry (see COVERAGE_CLASSIFICATION_RULES). Otherwise
      // the record is demoted to system_indeterminate: the runner refuses to
      // treat an unattributed exclusion as an exclusion, and no join is
      // attempted because the record's receipt-requirement status is unknown.
      // Nor does it stand when the source lists the same exact action under
      // another classification too: an action is in scope or it is not.
      const conflict = conflicting.has(joinKey(record));
      if (!conflict && resolveCoverageClassificationRule(record.classification, record.classification_rule_id)) {
        (record.classification === 'excluded' ? excluded : exception).push(record);
      } else {
        systemIndeterminate.push({
          ...record,
          reclassification_reason: conflict ? 'classification_conflict'
            : record.classification_rule_id === undefined
              ? 'classification_rule_missing'
              : 'classification_rule_unresolved',
        });
      }
      continue;
    }
    const match = matches.get(record.record_id);
    if (!match) {
      effectWithoutReceipt.push({ ...record, ...effectReasons.get(record.record_id) });
      continue;
    }
    matched.push({
      caid: record.caid,
      action_digest: record.action_digest,
      system_record_id: record.record_id,
      receipt_record_id: match.receipt.record_id,
      // Left out where nobody can say which came first. The report counts those, and one more
      // member on every match would lower the number of records that fit into a report.
      ...(match.order === 'not_established' ? {} : { approval_order: match.order }),
    });
  }
  const usedReceipts = new Set([...matches.values()].map((match) => match.receipt.record_id));
  const receiptedWithoutObservation: RiskRecord[] = receiptRecords
    .filter((record) => record.classification === 'receipt' && !usedReceipts.has(record.record_id))
    .map((record) => ({ ...record, ...receiptReasons.get(record.record_id) }));
  const indeterminate = receiptRecords
    .filter((record) => record.classification === 'indeterminate');
  const joins: CoverageReconciliationJoins = {
    matched: matched.length,
    effect_without_receipt: effectWithoutReceipt.length,
    receipted_without_observation: receiptedWithoutObservation.length,
    indeterminate: indeterminate.length,
    system_indeterminate: systemIndeterminate.length,
    excluded: excluded.length,
    exception: exception.length,
  };
  const count = (records: readonly RiskRecord[], member: string, value?: string) => (
    records.filter((record) => record[member] === value).length);
  return {
    joins,
    reasons: {
      effect_without_receipt: {
        no_receipt: count(effectWithoutReceipt, 'reason'),
        repeated_effect: count(effectWithoutReceipt, 'reason', 'repeated_effect'),
        approved_after_effect: count(effectWithoutReceipt, 'reason', 'approved_after_effect'),
      },
      receipted_without_observation: {
        no_observation: count(receiptedWithoutObservation, 'reason'),
        repeated_receipt: count(receiptedWithoutObservation, 'reason', 'repeated_receipt'),
        approved_after_effect: count(receiptedWithoutObservation, 'reason', 'approved_after_effect'),
        not_classified_as_effect: count(receiptedWithoutObservation, 'reason', 'not_classified_as_effect'),
      },
    },
    approval_order: {
      max_clock_skew_ms: frame.maxClockSkewMs,
      before_effect: count(matched, 'approval_order', 'before_effect'),
      within_clock_skew: count(matched, 'approval_order', 'within_clock_skew'),
      not_established: count(matched, 'approval_order'),
    },
    findings: {
      matched,
      effect_without_receipt: effectWithoutReceipt,
      receipted_without_observation: receiptedWithoutObservation,
      indeterminate,
      system_indeterminate: systemIndeterminate,
      excluded,
      exception,
    },
  };
}

export function runCoverageReconciliation(
  input: {
    run_id: string;
    attestation_id: string;
    relying_party_id: string;
    program: RiskRecord;
    period: { start: string; end: string };
    census_digest: string;
    system_of_record: { artifact: unknown; records: CoveragePopulationRecord[] };
    receipt_population: { artifact: unknown; records: CoveragePopulationRecord[] };
    generated_at: string;
    expires_at: string;
    timestamp_anchor: RiskRecord | null;
  },
  options: CoverageRunnerOptions,
  signer: { issuer_id: string; key_id: string; private_key: any },
) {
  if (!riskRecord(input)
      || !riskIdentifier(input.run_id)
      || !riskIdentifier(input.attestation_id)
      || !riskIdentifier(input.relying_party_id)
      || !period(input.period)
      || !RISK_DIGEST.test(input.census_digest)
      || !riskRecord(input.system_of_record)
      || !riskRecord(input.receipt_population)) {
    throw new TypeError('coverage reconciliation input is invalid');
  }
  requiredPin(options.system_of_record_pin);
  requiredPin(options.receipt_population_pin);
  const maxClockSkewMs = clockSkew(options.max_clock_skew_ms);
  const systemVerification = verifyCoverageSourceInventory(
    input.system_of_record.artifact,
    input.system_of_record.records,
    {
      trusted_keys: options.trusted_keys,
      now: options.now,
      expected_inventory_kind: 'system_of_record',
      expected_source_system_id: options.system_of_record_pin.source_system_id,
      expected_mapping_profile_digest: options.system_of_record_pin.mapping_profile_digest,
      expected_source_operator_id: options.system_of_record_pin.source_operator_id,
    },
  );
  if (!systemVerification.accepted || !('body' in systemVerification)) {
    throw new TypeError(`system-of-record inventory refused: ${systemVerification.reason}`);
  }
  const receiptVerification = verifyCoverageSourceInventory(
    input.receipt_population.artifact,
    input.receipt_population.records,
    {
      trusted_keys: options.trusted_keys,
      now: options.now,
      expected_inventory_kind: 'receipt_population',
      expected_source_system_id: options.receipt_population_pin.source_system_id,
      expected_mapping_profile_digest: options.receipt_population_pin.mapping_profile_digest,
      expected_source_operator_id: options.receipt_population_pin.source_operator_id,
    },
  );
  if (!receiptVerification.accepted || !('body' in receiptVerification)) {
    throw new TypeError(`receipt inventory refused: ${receiptVerification.reason}`);
  }
  const systemBody = systemVerification.body as RiskRecord;
  const receiptBody = receiptVerification.body as RiskRecord;
  if (!samePeriod(systemBody.period, input.period)
      || !samePeriod(receiptBody.period, input.period)) {
    throw new TypeError('coverage source inventory period mismatch');
  }
  if (options.require_independent_source_issuers !== false
      && systemBody.source_operator_id === receiptBody.source_operator_id) {
    throw new TypeError('coverage reconciliation requires independent source issuers');
  }

  const systemRecords = normalizeRecords('system_of_record', input.system_of_record.records);
  const receiptRecords = normalizeRecords('receipt_population', input.receipt_population.records);
  assertCrossPopulationIdentity(systemRecords, receiptRecords);

  const { joins, reasons, approval_order, findings } = joinCoveragePopulations(systemRecords, receiptRecords, {
    maxClockSkewMs,
    periodStart: riskInstant(input.period.start),
    periodEnd: riskInstant(input.period.end),
  });
  // Refuse, with a named reason, before emitting anything if the bins do not
  // sum back to the SIGNED record counts of both populations. The report
  // carries both signed counts and every bin count so a reader can re-check
  // the sums independently.
  assertCoveragePopulationConservation(joins, {
    system_record_count: systemBody.record_count as number,
    receipt_record_count: receiptBody.record_count as number,
  });

  const generated = riskInstant(input.generated_at);
  const expires = riskInstant(input.expires_at);
  if (!Number.isFinite(generated) || !Number.isFinite(expires)
      || generated < riskInstant(input.period.end) || expires <= generated) {
    throw new TypeError('coverage reconciliation report validity window is invalid');
  }
  const report = riskFreeze({
    '@version': COVERAGE_RECONCILIATION_REPORT_VERSION,
    run_id: input.run_id,
    relying_party_id: input.relying_party_id,
    program: riskClone(input.program),
    period: riskClone(input.period),
    system_of_record: {
      inventory_id: systemBody.inventory_id,
      source_system_id: systemBody.source_system_id,
      source_operator_id: systemBody.source_operator_id,
      inventory_digest: systemVerification.inventory_digest,
      population_root: systemBody.population_root,
      count: systemBody.record_count,
    },
    receipt_population: {
      inventory_id: receiptBody.inventory_id,
      source_system_id: receiptBody.source_system_id,
      source_operator_id: receiptBody.source_operator_id,
      inventory_digest: receiptVerification.inventory_digest,
      population_root: receiptBody.population_root,
      count: receiptBody.record_count,
    },
    joins,
    reasons,
    approval_order,
    findings,
    generated_at: input.generated_at,
    claim_boundary: COVERAGE_REPORT_CLAIM_BOUNDARY,
  });
  const reportHash = riskDigest(report);
  const attestation = signCoverageReconciliationAttestation({
    attestation_id: input.attestation_id,
    relying_party_id: input.relying_party_id,
    program: riskClone(input.program),
    period: riskClone(input.period),
    coverage_report_hash: reportHash,
    census_digest: input.census_digest,
    system_of_record: {
      inventory_id: systemBody.inventory_id,
      population_root: systemBody.population_root,
      count: systemBody.record_count,
    },
    receipt_population: {
      inventory_id: receiptBody.inventory_id,
      population_root: receiptBody.population_root,
      count: receiptBody.record_count,
    },
    joins: riskClone(joins),
    issued_at: input.generated_at,
    expires_at: input.expires_at,
    timestamp_anchor: riskClone(input.timestamp_anchor),
    claim_boundary: 'signed_reconciliation_of_supplied_populations_not_population_completeness',
  }, signer);
  return riskFreeze({ report, report_hash: reportHash, attestation });
}

// ===========================================================================
// EP-COVERAGE-SOURCE-INVENTORY-v3 -- hybrid (Ed25519 + ML-DSA-65) source inventory
// ===========================================================================
/**
 * REFERENCE-DERIVED HYBRID MIGRATION, applied through the SHARED EP-RISK-HYBRID-v2
 * helper (reliance-risk-crypto.ts). Same five moves as the -v3 attestation twin
 * in coverage-reconciliation-attestation.ts:
 *
 * 1. VERSION BUMP, NOT A FIELD BUMP. This family was already at -v2 for the
 *    unrelated join-bin-rename reason documented at the top of this file, so
 *    the hybrid marker is a fresh -v3. The existing verifyCoverageSourceInventory
 *    (above) is untouched and refuses a -v3 inventory on
 *    `artifact['@version'] !== COVERAGE_SOURCE_INVENTORY_VERSION` inside
 *    verifyRiskBody, BEFORE any signature inspection, and never crashes.
 * 2. SET SHAPE reused verbatim from EP-RISK-HYBRID-v2 (profile,
 *    required_algorithms, key_id, body_digest, signatures[]).
 * 3. ANTI-STRIPPING BYTES committed by riskV2SigningBytes inside
 *    reliance-risk-crypto.ts, rebuilt by the verifier from the PRESENTED body,
 *    never from anything the artifact chooses.
 * 4. V1/V2 COMPATIBILITY: the existing sync verify path is unchanged; -v3
 *    verification is a SEPARATE async entry point.
 * 5. NAMED REFUSALS: never throws on caller input; an absent ML-DSA backend is
 *    'pq_backend_unavailable', never a skipped check.
 *
 * `EP-COVERAGE-POPULATION` (the record-set digest embedded inside the
 * SIGNED `population_root` field) and `EP-COVERAGE-RECONCILIATION-REPORT`
 * (the unsigned join output, integrity-bound to the attestation only via
 * `coverage_report_hash`) need no hybrid version: neither carries its own signature, so
 * neither has a stripping surface a second algorithm would close. Population
 * records travel inside the hybrid-signed source-inventory body; the report is
 * bound to a -v3 attestation by `verifyCoverageReconciliationReportBindingV3`
 * below, which checks the -v3 attestation marker in place of the -v2 one.
 */
export const COVERAGE_SOURCE_INVENTORY_V3_VERSION = 'EP-COVERAGE-SOURCE-INVENTORY-v3';

export async function signCoverageSourceInventoryV3(
  input: CoverageSourceInventoryInput,
  records: readonly CoveragePopulationRecord[],
  signer: RiskHybridSigner,
  options: RiskV2Options = {},
): Promise<RiskRecord> {
  const normalized = normalizeRecords(input.inventory_kind, records);
  const body: RiskRecord = {
    '@version': COVERAGE_SOURCE_INVENTORY_V3_VERSION,
    ...riskClone(input),
    record_count: normalized.length,
    population_root: coveragePopulationRoot(input.inventory_kind, normalized),
    claim_boundary: COVERAGE_SOURCE_CLAIM_BOUNDARY,
  };
  validateSourceBody(body, COVERAGE_SOURCE_INVENTORY_V3_VERSION);
  if (signer.issuer_id !== body.source_operator_id) {
    throw new TypeError('coverage source inventory issuer must be the source operator');
  }
  return signRiskBodyV2(COVERAGE_SOURCE_INVENTORY_V3_VERSION, body, signer, options);
}

/** FAIL-CLOSED hybrid verify; a -v3 inventory NEVER verifies on one leg alone. */
export async function verifyCoverageSourceInventoryV3(
  artifact: unknown,
  records: readonly CoveragePopulationRecord[],
  options: {
    trusted_keys?: TrustedRiskKeysV2;
    now?: string | number;
    expected_inventory_kind?: CoverageInventoryKind;
    expected_source_system_id?: string;
    expected_mapping_profile_digest?: string;
    expected_source_operator_id?: string;
  } & RiskV2Options = {},
) {
  const refuse = (reason: string, verified = false, inventoryDigest: string | null = null) => ({
    accepted: false,
    verified,
    reason,
    inventory_digest: inventoryDigest,
    claim_boundary: COVERAGE_SOURCE_CLAIM_BOUNDARY,
  });
  const signed = await verifyRiskBodyV2(artifact, COVERAGE_SOURCE_INVENTORY_V3_VERSION, options.trusted_keys, options);
  if (!signed.valid || !signed.body) return refuse(signed.reason ?? 'inventory_invalid');
  const { issuer, ...payload } = signed.body;
  if (issuer.id !== payload.source_operator_id) {
    return refuse('source_operator_issuer_mismatch', true, signed.artifact_digest);
  }
  try {
    validateSourceBody(payload, COVERAGE_SOURCE_INVENTORY_V3_VERSION);
  } catch {
    return refuse('inventory_schema_invalid', true, signed.artifact_digest);
  }
  if (options.expected_inventory_kind === undefined
      || options.expected_source_system_id === undefined
      || options.expected_mapping_profile_digest === undefined) {
    return refuse('context_binding_required', true, signed.artifact_digest);
  }
  if (payload.inventory_kind !== options.expected_inventory_kind) {
    return refuse('inventory_kind_mismatch', true, signed.artifact_digest);
  }
  if (payload.source_system_id !== options.expected_source_system_id) {
    return refuse('source_system_mismatch', true, signed.artifact_digest);
  }
  if (payload.mapping_profile_digest !== options.expected_mapping_profile_digest) {
    return refuse('mapping_profile_mismatch', true, signed.artifact_digest);
  }
  if (options.expected_source_operator_id !== undefined
      && payload.source_operator_id !== options.expected_source_operator_id) {
    return refuse('source_operator_mismatch', true, signed.artifact_digest);
  }
  const now = options.now === undefined
    ? Date.now()
    : (typeof options.now === 'string' ? Date.parse(options.now) : Number(options.now));
  if (!Number.isFinite(now)) return refuse('verification_time_invalid', true, signed.artifact_digest);
  if (now < riskInstant(payload.issued_at)) return refuse('inventory_not_yet_issued', true, signed.artifact_digest);
  if (now >= riskInstant(payload.expires_at)) return refuse('inventory_expired', true, signed.artifact_digest);
  let root: string;
  try {
    root = coveragePopulationRoot(payload.inventory_kind, records);
  } catch {
    return refuse('population_invalid', true, signed.artifact_digest);
  }
  if (records.length !== payload.record_count) {
    return refuse('population_count_mismatch', true, signed.artifact_digest);
  }
  if (root !== payload.population_root) {
    return refuse('population_root_mismatch', true, signed.artifact_digest);
  }
  return {
    accepted: true,
    verified: true,
    reason: null,
    inventory_digest: signed.artifact_digest,
    body: riskFreeze(riskClone(payload)),
    claim_boundary: COVERAGE_SOURCE_CLAIM_BOUNDARY,
  };
}

/**
 * Verify only the digest binding between a report and a -v3 hybrid attestation
 * envelope. The mirror of verifyCoverageReconciliationReportBinding for a -v3
 * attestation: the report schema itself is the same for both, since it carries
 * no signature of its own to strip a leg from.
 * Callers MUST separately verify the attestation signature and relying-party
 * context with verifyCoverageReconciliationAttestationV3.
 */
export function verifyCoverageReconciliationReportBindingV3(
  report: unknown,
  attestation: unknown,
) {
  if (!riskRecord(report) || !BINDABLE_REPORT_VERSIONS.has(report['@version'])) {
    return { accepted: false, reason: 'coverage_report_invalid', report_hash: null };
  }
  if (!riskRecord(attestation)
      || attestation['@version'] !== COVERAGE_RECONCILIATION_ATTESTATION_V3_VERSION
      || !RISK_DIGEST.test(attestation.coverage_report_hash)) {
    return { accepted: false, reason: 'coverage_attestation_invalid', report_hash: null };
  }
  let reportHash: string;
  try {
    reportHash = riskDigest(report);
  } catch {
    return { accepted: false, reason: 'coverage_report_invalid', report_hash: null };
  }
  if (reportHash !== attestation.coverage_report_hash) {
    return { accepted: false, reason: 'coverage_report_hash_mismatch', report_hash: reportHash };
  }
  return { accepted: true, reason: null, report_hash: reportHash };
}

export interface CoverageRunnerV3Options {
  trusted_keys: TrustedRiskKeysV2;
  now: string | number;
  system_of_record_pin: CoverageSourcePin;
  receipt_population_pin: CoverageSourcePin;
  require_independent_source_issuers?: boolean;
  /** How much earlier than its approval an effect may be dated, from 0 to 300000. The report states it. */
  max_clock_skew_ms?: number;
  mldsaBackend?: RiskV2Options['mldsaBackend'];
  mldsaBackendLoader?: RiskV2Options['mldsaBackendLoader'];
}

/**
 * Hybrid twin of runCoverageReconciliation: both supplied source inventories
 * must be EP-COVERAGE-SOURCE-INVENTORY-v3 hybrid artifacts, and the emitted
 * attestation is signed as EP-COVERAGE-RECONCILIATION-ATTESTATION-v3. The join
 * and conservation logic is identical pure structural code shared with the v1
 * runner above (normalizeRecords, assertCrossPopulationIdentity,
 * joinCoveragePopulations, assertCoveragePopulationConservation); only the source-inventory and
 * attestation SIGNATURE verification/issuance are hybrid.
 */
export async function runCoverageReconciliationV3(
  input: {
    run_id: string;
    attestation_id: string;
    relying_party_id: string;
    program: RiskRecord;
    period: { start: string; end: string };
    census_digest: string;
    system_of_record: { artifact: unknown; records: CoveragePopulationRecord[] };
    receipt_population: { artifact: unknown; records: CoveragePopulationRecord[] };
    generated_at: string;
    expires_at: string;
    timestamp_anchor: RiskRecord | null;
  },
  options: CoverageRunnerV3Options,
  signer: RiskHybridSigner,
) {
  if (!riskRecord(input)
      || !riskIdentifier(input.run_id)
      || !riskIdentifier(input.attestation_id)
      || !riskIdentifier(input.relying_party_id)
      || !period(input.period)
      || !RISK_DIGEST.test(input.census_digest)
      || !riskRecord(input.system_of_record)
      || !riskRecord(input.receipt_population)) {
    throw new TypeError('coverage reconciliation input is invalid');
  }
  requiredPin(options.system_of_record_pin);
  requiredPin(options.receipt_population_pin);
  const maxClockSkewMs = clockSkew(options.max_clock_skew_ms);
  const agility: RiskV2Options = {};
  if (options.mldsaBackend !== undefined) agility.mldsaBackend = options.mldsaBackend;
  if (options.mldsaBackendLoader !== undefined) agility.mldsaBackendLoader = options.mldsaBackendLoader;
  // Taken before the first wait, because the lists still belong to the caller. What is checked
  // against the signed root has to be what is joined.
  const taken = ({ artifact, records }: { artifact: unknown; records: readonly CoveragePopulationRecord[] }) => ({
    artifact, records: Array.isArray(records) ? records.map((record) => (riskRecord(record) ? { ...record } : record)) : records,
  });
  const system = taken(input.system_of_record);
  const receipts = taken(input.receipt_population);

  const systemVerification = await verifyCoverageSourceInventoryV3(
    system.artifact,
    system.records,
    {
      trusted_keys: options.trusted_keys,
      now: options.now,
      expected_inventory_kind: 'system_of_record',
      expected_source_system_id: options.system_of_record_pin.source_system_id,
      expected_mapping_profile_digest: options.system_of_record_pin.mapping_profile_digest,
      expected_source_operator_id: options.system_of_record_pin.source_operator_id,
      ...agility,
    },
  );
  if (!systemVerification.accepted || !('body' in systemVerification)) {
    throw new TypeError(`system-of-record inventory refused: ${systemVerification.reason}`);
  }
  const receiptVerification = await verifyCoverageSourceInventoryV3(
    receipts.artifact,
    receipts.records,
    {
      trusted_keys: options.trusted_keys,
      now: options.now,
      expected_inventory_kind: 'receipt_population',
      expected_source_system_id: options.receipt_population_pin.source_system_id,
      expected_mapping_profile_digest: options.receipt_population_pin.mapping_profile_digest,
      expected_source_operator_id: options.receipt_population_pin.source_operator_id,
      ...agility,
    },
  );
  if (!receiptVerification.accepted || !('body' in receiptVerification)) {
    throw new TypeError(`receipt inventory refused: ${receiptVerification.reason}`);
  }
  const systemBody = systemVerification.body as RiskRecord;
  const receiptBody = receiptVerification.body as RiskRecord;
  if (!samePeriod(systemBody.period, input.period)
      || !samePeriod(receiptBody.period, input.period)) {
    throw new TypeError('coverage source inventory period mismatch');
  }
  if (options.require_independent_source_issuers !== false
      && systemBody.source_operator_id === receiptBody.source_operator_id) {
    throw new TypeError('coverage reconciliation requires independent source issuers');
  }

  const systemRecords = normalizeRecords('system_of_record', system.records);
  const receiptRecords = normalizeRecords('receipt_population', receipts.records);
  assertCrossPopulationIdentity(systemRecords, receiptRecords);

  const { joins, reasons, approval_order, findings } = joinCoveragePopulations(systemRecords, receiptRecords, {
    maxClockSkewMs,
    periodStart: riskInstant(input.period.start),
    periodEnd: riskInstant(input.period.end),
  });
  assertCoveragePopulationConservation(joins, {
    system_record_count: systemBody.record_count as number,
    receipt_record_count: receiptBody.record_count as number,
  });

  const generated = riskInstant(input.generated_at);
  const expires = riskInstant(input.expires_at);
  if (!Number.isFinite(generated) || !Number.isFinite(expires)
      || generated < riskInstant(input.period.end) || expires <= generated) {
    throw new TypeError('coverage reconciliation report validity window is invalid');
  }
  const report = riskFreeze({
    '@version': COVERAGE_RECONCILIATION_REPORT_VERSION,
    run_id: input.run_id,
    relying_party_id: input.relying_party_id,
    program: riskClone(input.program),
    period: riskClone(input.period),
    system_of_record: {
      inventory_id: systemBody.inventory_id,
      source_system_id: systemBody.source_system_id,
      source_operator_id: systemBody.source_operator_id,
      inventory_digest: systemVerification.inventory_digest,
      population_root: systemBody.population_root,
      count: systemBody.record_count,
    },
    receipt_population: {
      inventory_id: receiptBody.inventory_id,
      source_system_id: receiptBody.source_system_id,
      source_operator_id: receiptBody.source_operator_id,
      inventory_digest: receiptVerification.inventory_digest,
      population_root: receiptBody.population_root,
      count: receiptBody.record_count,
    },
    joins,
    reasons,
    approval_order,
    findings,
    generated_at: input.generated_at,
    claim_boundary: COVERAGE_REPORT_CLAIM_BOUNDARY,
  });
  const reportHash = riskDigest(report);
  const attestation = await signCoverageReconciliationAttestationV3({
    attestation_id: input.attestation_id,
    relying_party_id: input.relying_party_id,
    program: riskClone(input.program),
    period: riskClone(input.period),
    coverage_report_hash: reportHash,
    census_digest: input.census_digest,
    system_of_record: {
      inventory_id: systemBody.inventory_id,
      population_root: systemBody.population_root,
      count: systemBody.record_count,
    },
    receipt_population: {
      inventory_id: receiptBody.inventory_id,
      population_root: receiptBody.population_root,
      count: receiptBody.record_count,
    },
    joins: riskClone(joins),
    issued_at: input.generated_at,
    expires_at: input.expires_at,
    timestamp_anchor: riskClone(input.timestamp_anchor),
    claim_boundary: 'signed_reconciliation_of_supplied_populations_not_population_completeness',
  }, signer, agility);
  return riskFreeze({ report, report_hash: reportHash, attestation });
}
