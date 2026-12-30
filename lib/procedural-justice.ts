/**
 * EP Procedural Justice Layer
 * 
 * Formalizes the human governance side of EP:
 *   - Operator roles and permissions
 *   - Evidence visibility tiers
 *   - Dispute/appeal/continuity state machines
 *   - Abuse detection and throttling
 *   - Operator auditability
 * 
 * Constitutional principle: trust must never be more powerful than appeal.
 * 
 * @license Apache-2.0
 */

import type { SupabaseClient } from '@supabase/supabase-js';
import { emitAudit } from '@/lib/ep-ix';

// =============================================================================
// 1. OPERATOR ROLES
// =============================================================================

export interface OperatorRoleDefinition {
  description: string;
  permissions: string[];
  requires_auth: boolean;
  requires_role?: string;
}

export const OPERATOR_ROLES: Record<string, OperatorRoleDefinition> = {
  reporter: {
    description: 'Can file reports and human appeals. No auth required.',
    permissions: ['report.file', 'appeal.file'],
    requires_auth: false,
  },
  disputant: {
    description: 'Can file disputes against specific receipts. Requires entity auth.',
    permissions: ['dispute.file', 'dispute.respond', 'evidence.submit'],
    requires_auth: true,
  },
  respondent: {
    description: 'Entity responding to a dispute filed against them.',
    permissions: ['dispute.respond', 'evidence.submit'],
    requires_auth: true,
  },
  reviewer: {
    description: 'Can review disputes, approve/reject continuity. Operator-level.',
    permissions: [
      'dispute.review', 'dispute.resolve',
      'continuity.review', 'continuity.resolve',
      'report.review', 'report.dismiss',
      'evidence.view_restricted',
    ],
    requires_auth: true,
    requires_role: 'reviewer',
  },
  appeal_reviewer: {
    description: 'Can review appeals of dispute resolutions. Senior operator.',
    permissions: [
      'appeal.review', 'appeal.resolve',
      'dispute.override',
      'evidence.view_restricted',
      'redaction.manage',
    ],
    requires_auth: true,
    requires_role: 'appeal_reviewer',
  },
  operator: {
    description: 'Full protocol operator. Can manage all trust-changing actions.',
    permissions: [
      'dispute.review', 'dispute.resolve', 'dispute.override',
      'continuity.review', 'continuity.resolve', 'continuity.freeze',
      'report.review', 'report.dismiss',
      'appeal.review', 'appeal.resolve',
      'entity.suspend', 'entity.unsuspend',
      'evidence.view_all', 'evidence.redact',
      'redaction.manage',
      'audit.view',
      'release_lock.reconcile',
      'commit_key.revoke',
      'dispute.adjudicate',
    ],
    requires_auth: true,
    requires_role: 'operator',
  },
  host_verifier: {
    description: 'External host that can verify identity bindings.',
    permissions: ['binding.verify', 'binding.revoke'],
    requires_auth: true,
    requires_role: 'host_verifier',
  },
};

/**
 * Check if a role has a specific permission.
 */
export function hasPermission(role: string, permission: string): boolean {
  const roleDef = OPERATOR_ROLES[role];
  if (!roleDef) return false;
  return roleDef.permissions.includes(permission);
}

// =============================================================================
// 1b. DUAL-CONTROL FOR TRUST-SENSITIVE ACTIONS
// =============================================================================

/**
 * Actions that require two distinct operator confirmations (dual-control).
 * These are trust-sensitive operations where a single operator acting alone
 * poses an unacceptable risk of abuse or error.
 */
export const DUAL_CONTROL_ACTIONS = new Set([
  'entity.suspend',
  'entity.unsuspend',
  'dispute.override',
  'evidence.redact',
  'redaction.manage',
]);

/**
 * Require dual-control authorization for trust-sensitive actions.
 *
 * For actions in DUAL_CONTROL_ACTIONS, two distinct operators must both
 * confirm the action independently. For all other actions, a single
 * operator with the required permission is sufficient.
 *
 * @param {string} action - The action being authorized (e.g. 'entity.suspend')
 * @param {string} firstOperatorId - ID of the first confirming operator
 * @param {string} secondOperatorId - ID of the second confirming operator (may be null for non-dual-control actions)
 * @param {string} firstOperatorRole - Role of the first operator
 * @param {string} [secondOperatorRole] - Role of the second operator
 * @returns {{ authorized: boolean, reason?: string }}
 */
export function requireDualControl(
  action: string,
  firstOperatorId: string,
  secondOperatorId: string | null | undefined,
  firstOperatorRole: string,
  secondOperatorRole?: string,
): { authorized: boolean; reason?: string } {
  // Check that the first operator has the required permission
  if (!hasPermission(firstOperatorRole, action)) {
    return { authorized: false, reason: `First operator role '${firstOperatorRole}' lacks permission '${action}'` };
  }

  // For non-dual-control actions, single operator is sufficient
  if (!DUAL_CONTROL_ACTIONS.has(action)) {
    return { authorized: true };
  }

  // Dual-control: second operator is required
  if (!secondOperatorId) {
    return { authorized: false, reason: `Action '${action}' requires dual-control: two distinct operators must confirm` };
  }

  // Dual-control: operators must be different people
  if (firstOperatorId === secondOperatorId) {
    return { authorized: false, reason: 'Dual-control requires two different operators — same operator cannot confirm twice' };
  }

  // Check that the second operator also has the required permission
  // (secondOperatorRole is guaranteed defined here: dual-control actions always
  // supply it alongside secondOperatorId, checked above.)
  if (!hasPermission(secondOperatorRole as string, action)) {
    return { authorized: false, reason: `Second operator role '${secondOperatorRole}' lacks permission '${action}'` };
  }

  return { authorized: true };
}

// =============================================================================
// 2. EVIDENCE VISIBILITY TIERS
// =============================================================================

export interface VisibilityTierDefinition {
  level: number;
  description: string;
  includes: string[];
  excludes: string[];
}

export const VISIBILITY_TIERS: Record<string, VisibilityTierDefinition> = {
  public_summary: {
    level: 0,
    description: 'Visible to anyone. Sanitized summary only.',
    includes: ['entity_id', 'status', 'reason_category', 'outcome', 'created_at'],
    excludes: ['raw_evidence', 'internal_notes', 'operator_reasoning'],
  },
  redacted_public: {
    level: 1,
    description: 'Visible to authenticated entities. Proof types shown, contents redacted.',
    includes: ['entity_id', 'status', 'reason', 'proof_types', 'outcome', 'timeline'],
    excludes: ['raw_evidence', 'internal_notes', 'sensitive_identifiers'],
  },
  restricted: {
    level: 2,
    description: 'Visible to dispute parties and reviewers only.',
    includes: ['full_evidence', 'proof_payloads', 'timeline', 'reasoning'],
    excludes: ['internal_notes', 'operator_private_reasoning'],
  },
  operator_only: {
    level: 3,
    description: 'Visible only to operators and appeal reviewers.',
    includes: ['everything'],
    excludes: [],
  },
};

/**
 * Filter evidence object based on visibility tier.
 */
export function filterByVisibility(
  evidence: Record<string, unknown>,
  tier: string,
  role: string,
): Record<string, unknown> {
  const tierDef = VISIBILITY_TIERS[tier];
  if (!tierDef) return {};

  // Operators see everything
  if (role === 'operator' || role === 'appeal_reviewer') {
    return evidence;
  }

  const filtered: Record<string, unknown> = {};
  for (const key of tierDef.includes) {
    if (key === 'everything') return evidence;
    if (evidence[key] !== undefined) filtered[key] = evidence[key];
  }
  return filtered;
}

// =============================================================================
// 3. STATE MACHINES
// =============================================================================

/**
 * Dispute state machine.
 * Valid transitions only — invalid transitions are rejected.
 */
export interface StateDefinition {
  description: string;
  valid_transitions: string[];
  timeout_action?: string | null;
  timeout_days?: number;
  terminal?: boolean;
}

export const DISPUTE_STATES: Record<string, StateDefinition> = {
  open: {
    description: 'Dispute filed, awaiting response',
    valid_transitions: ['under_review', 'withdrawn'],
    timeout_action: 'escalate_to_under_review',
    timeout_days: 7,
  },
  under_review: {
    description: 'Response received or deadline passed, under operator review',
    valid_transitions: ['upheld', 'reversed', 'dismissed', 'appealed'],
    timeout_action: null,
  },
  upheld: {
    description: 'Dispute upheld — receipt stands, dispute dismissed in favor of receipt',
    valid_transitions: ['appealed'],
    terminal: false,
  },
  reversed: {
    description: 'Receipt reversed — trust recomputed, graph_weight → 0',
    valid_transitions: ['appealed'],
    terminal: false,
  },
  dismissed: {
    description: 'Dispute dismissed — insufficient evidence or invalid claim',
    valid_transitions: ['appealed'],
    terminal: false,
  },
  appealed: {
    description: 'Resolution appealed — escalated to appeal reviewer',
    valid_transitions: ['appeal_upheld', 'appeal_reversed', 'appeal_dismissed'],
    timeout_action: null,
  },
  appeal_upheld: {
    description: 'Appeal upheld — original resolution stands',
    valid_transitions: [],
    terminal: true,
  },
  appeal_reversed: {
    description: 'Appeal reversed — original resolution overturned',
    valid_transitions: [],
    terminal: true,
  },
  appeal_dismissed: {
    description: 'Appeal dismissed',
    valid_transitions: [],
    terminal: true,
  },
  withdrawn: {
    description: 'Dispute withdrawn by the filing party',
    valid_transitions: [],
    terminal: true,
  },
};

/**
 * Continuity state machine.
 */
export const CONTINUITY_STATES: Record<string, StateDefinition> = {
  pending: {
    description: 'Claim filed, challenge window open',
    valid_transitions: ['under_challenge', 'approved_full', 'approved_partial', 'rejected', 'frozen_pending_dispute', 'expired'],
    timeout_action: 'auto_approve_if_unchallenged',
    timeout_days: 7,
  },
  under_challenge: {
    description: 'Challenge received, requires operator review',
    valid_transitions: ['approved_full', 'approved_partial', 'rejected', 'expired'],
    timeout_action: null,
  },
  frozen_pending_dispute: {
    description: 'Blocked by active disputes on old entity',
    valid_transitions: ['pending', 'rejected', 'expired'],
    timeout_action: null,
  },
  approved_full: {
    description: 'Full trust transfer approved',
    valid_transitions: [],
    terminal: true,
  },
  approved_partial: {
    description: 'Partial trust transfer — confidence dampened',
    valid_transitions: [],
    terminal: true,
  },
  rejected: {
    description: 'Continuity denied',
    valid_transitions: [],
    terminal: true,
  },
  expired: {
    description: '30-day deadline passed without resolution',
    valid_transitions: [],
    terminal: true,
  },
};

/**
 * Validate a state transition.
 * Returns { valid: true } or { valid: false, reason: '...' }
 */
export function validateTransition(
  stateMachine: Record<string, StateDefinition>,
  currentState: string,
  targetState: string,
): { valid: boolean; reason?: string } {
  const state = stateMachine[currentState];
  if (!state) return { valid: false, reason: `Unknown current state: ${currentState}` };
  if (state.terminal) return { valid: false, reason: `State '${currentState}' is terminal — no transitions allowed` };
  if (!state.valid_transitions.includes(targetState)) {
    return { valid: false, reason: `Invalid transition: '${currentState}' → '${targetState}'. Valid: ${state.valid_transitions.join(', ')}` };
  }
  return { valid: true };
}

// =============================================================================
// 4. ABUSE DETECTION
// =============================================================================

/**
 * Abuse patterns to detect. `rate_limit` refuses a request, and only for what
 * its filer did. `flag_for_review` refuses nothing: the request is accepted and
 * logged for the operator. What others did must not keep an appeal out, or an
 * entity could silence reports about itself and disputes against it.
 */
export interface AbusePatternDefinition {
  description: string;
  detection: string;
  threshold: number;
  action: string;
}

export const ABUSE_PATTERNS: Record<string, AbusePatternDefinition> = {
  repeated_identical_reports: {
    description: 'Same IP hash reporting the same entity with the same type multiple times in 24h',
    detection: 'count reports with matching (entity_id, report_type, reporter_ip_hash) in trust_reports within 24h window',
    threshold: 5,
    action: 'rate_limit',
  },
  brigading: {
    description: 'Too many total reports against same entity in short window',
    detection: 'count total reports for same entity_id in trust_reports within 24h window',
    threshold: 10,
    action: 'flag_for_review',
  },
  ip_report_flooding: {
    description: 'Same IP hash filing too many reports in 24h',
    detection: 'count reports with matching reporter_ip_hash in trust_reports within 24h window',
    threshold: 10,
    action: 'rate_limit',
  },
  retaliatory_filing: {
    description: 'Dispute filed against entity that recently filed a dispute against the filer',
    detection: 'check if entity B filed dispute against A within 24h of A filing against B',
    threshold: 1,
    action: 'flag_for_review',
  },
  continuity_challenge_spam: {
    description: 'Multiple challenges against same continuity claim from same source',
    detection: 'count challenges with matching (continuity_id, challenger_id) in 7d window',
    threshold: 2,
    action: 'rate_limit',
  },
  dispute_flooding: {
    description: 'Entity filing many disputes in short window',
    detection: 'count disputes filed by same entity in 24h window',
    threshold: 10,
    action: 'rate_limit',
  },
};

/**
 * Check for abuse patterns on a proposed action.
 * Returns { allowed: true }, or the pattern that applies: { allowed, pattern, action }.
 *
 * Consumer-facing appeal surfaces may choose graceful degradation, but trust-
 * bearing write paths MUST pass { failClosed: true } so unavailable counters
 * cannot be interpreted as evidence that an action is safe.
 */
export interface CheckAbuseParams {
  /** Reports: the public id of the entity. */
  entity_id?: string;
  report_type?: string;
  /** Without it no limit per address applies. */
  reporter_ip_hash?: string | null;
  /** Disputes: the internal id of the entity that files. */
  filer_entity_id?: string;
  /** Disputes: the disputed receipt. */
  receipt_id?: string;
}

export interface CheckAbuseResult {
  allowed: boolean;
  pattern?: string;
  action?: string;
}

export async function checkAbuse(
  supabase: SupabaseClient,
  actionType: string,
  params: CheckAbuseParams,
  { failClosed = false }: { failClosed?: boolean } = {},
): Promise<CheckAbuseResult> {
  const dayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

  function handleCheckFailure(error: unknown): void {
    if (failClosed) throw error;
  }

  /** The row with this id. There may be none: then the writer answers 404. */
  async function find(table: string, columns: string, idColumn: string, id?: string): Promise<any> {
    try {
      const { data, error } = await supabase.from(table).select(columns).eq(idColumn, id).maybeSingle();
      if (error) throw error;
      return data;
    } catch (error) {
      handleCheckFailure(error);
      return null;
    }
  }

  /** Whether the last 24 hours brought as many matching rows as the pattern allows. */
  async function reached(pattern: string, table: string, match: Record<string, unknown>): Promise<boolean> {
    try {
      let query = supabase.from(table).select('id', { count: 'exact', head: true });
      for (const [column, value] of Object.entries(match)) query = query.eq(column, value);
      const { count, error } = await query.gte('created_at', dayAgo);
      if (error) throw error;
      return (count || 0) >= ABUSE_PATTERNS[pattern].threshold;
    } catch (error) {
      handleCheckFailure(error);
      return false;
    }
  }

  const found = (pattern: string): CheckAbuseResult => {
    const { action } = ABUSE_PATTERNS[pattern];
    return { allowed: action !== 'rate_limit', pattern, action };
  };

  if (actionType === 'report') {
    const { report_type, reporter_ip_hash } = params;
    // A request names an entity by its public id, trust_reports by its internal one.
    const entity_id = (await find('entities', 'id', 'entity_id', params.entity_id))?.id;

    if (reporter_ip_hash) {
      const identical = { entity_id, report_type, reporter_ip_hash };
      if (entity_id && await reached('repeated_identical_reports', 'trust_reports', identical)) {
        return found('repeated_identical_reports');
      }
      if (await reached('ip_report_flooding', 'trust_reports', { reporter_ip_hash })) {
        return found('ip_report_flooding');
      }
    }
    if (entity_id && await reached('brigading', 'trust_reports', { entity_id })) return found('brigading');
  }

  if (actionType === 'dispute') {
    const filer = params.filer_entity_id;
    const receipt = await find('receipts', 'entity_id, submitted_by', 'receipt_id', params.receipt_id);
    // The other side of the receipt: whoever submitted it when it is about the
    // filer, otherwise the entity it is about.
    const otherSide = receipt?.entity_id === filer ? receipt?.submitted_by : receipt?.entity_id;

    if (await reached('dispute_flooding', 'disputes', { filed_by: filer })) return found('dispute_flooding');
    if (otherSide && await reached('retaliatory_filing', 'disputes', { entity_id: filer, filed_by: otherSide })) {
      return found('retaliatory_filing');
    }
  }

  return { allowed: true };
}

// =============================================================================
// 5. OPERATOR AUDIT TRAIL
// =============================================================================

/**
 * Record an operator action with full before/after state.
 */
export interface RecordOperatorActionParams {
  operatorId: string;
  operatorRole: string;
  targetType: string;
  targetId: string;
  action: string;
  beforeState: unknown;
  afterState: Record<string, unknown>;
  reasoning: string;
}

export async function recordOperatorAction(
  supabase: SupabaseClient,
  params: RecordOperatorActionParams,
): Promise<{ recorded: true }> {
  const { operatorId, operatorRole, targetType, targetId, action, beforeState, afterState, reasoning } = params;

  await emitAudit(
    `operator.${action}`,
    operatorId,
    'operator',
    targetType,
    targetId,
    action,
    beforeState,
    { ...afterState, reasoning, operator_role: operatorRole }
  );

  return { recorded: true };
}
