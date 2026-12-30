// SPDX-License-Identifier: Apache-2.0
// #5 Authority registry resolution for the guard signoff path.
//
// Principle: credentials prove control; AUTHORITIES prove permission. A passkey
// in approver_credentials proves someone holds a key; it does NOT prove they are
// still authorized to approve for this org, in this role, at this assurance
// class, up to this amount. Only the authorities registry answers that — and it
// fails closed.

import { ceilingRefusal, normalizeAuthorityRecord } from './authority/resolver.js';

/**
 * Assurance ordering: a higher class satisfies a lower requirement.
 * 'A' = approver-held device key (highest); 'C' = platform/software signer.
 */
const ASSURANCE_RANK = Object.freeze({ C: 1, B: 2, A: 3 });

function meetsAssurance(have, required) {
  if (!required) return true;
  return (ASSURANCE_RANK[have] || 0) >= (ASSURANCE_RANK[required] || 0);
}

export interface AuthorityCtx {
  role?: string;
  allowedRoles?: string[];
  actionType?: string;
  requireExplicitScope?: boolean;
  at?: string;
  requiredAssurance?: string;
  /** What the signed action moves. A grant with a ceiling covers nothing without them. */
  amount?: unknown;
  currency?: unknown;
}

export interface AuthorityVerdict {
  authorized: boolean;
  reason: string;
  assurance_class: string | null;
  authority_id?: string;
  role?: string | null;
  /** This grant fits in everything but the amount or its currency. */
  amount_refused?: true;
}

/** A signed action carries an amount that is not whole as a decimal string (canonicalAmount). */
function amountOf(value: unknown): unknown {
  return typeof value === 'string' && /^\d+\.\d+$/.test(value) ? Number(value) : value;
}

/**
 * Pure decision over a single authority record. No I/O — unit-testable.
 *
 * @param {object|null} record  the authorities row (or null if none found)
 * @param {{
 *   role?: string,
 *   allowedRoles?: string[],
 *   actionType?: string,
 *   requireExplicitScope?: boolean,
 *   at?: string,
 *   requiredAssurance?: string,
 *   amount?: number|string,
 *   currency?: string
 * }} ctx
 * @returns {{ authorized: boolean, reason: string, assurance_class: string|null, authority_id?: string, role?: string|null }}
 */
export function evaluateAuthority(record: Record<string, any> | null, {
  role,
  allowedRoles,
  actionType,
  requireExplicitScope = false,
  at,
  requiredAssurance,
  amount,
  currency,
}: AuthorityCtx = {}): AuthorityVerdict {
  const now = at || new Date().toISOString();
  if (!record) return { authorized: false, reason: 'no_active_authority', assurance_class: null };
  if (record.revoked_at) return { authorized: false, reason: 'authority_revoked', assurance_class: null };
  if (record.status && record.status !== 'active') {
    return { authorized: false, reason: `authority_${record.status}`, assurance_class: null };
  }
  if (record.valid_from && record.valid_from > now) {
    return { authorized: false, reason: 'authority_not_yet_valid', assurance_class: null };
  }
  if (record.valid_to && record.valid_to < now) {
    return { authorized: false, reason: 'authority_expired', assurance_class: null };
  }
  if (role && record.role !== role) {
    return { authorized: false, reason: 'wrong_role', assurance_class: null };
  }
  if (allowedRoles !== undefined
      && (!Array.isArray(allowedRoles) || !allowedRoles.includes(record.role))) {
    return { authorized: false, reason: 'role_not_allowed', assurance_class: null };
  }
  if (requireExplicitScope && !actionType) {
    return { authorized: false, reason: 'action_type_required', assurance_class: null };
  }
  if (requireExplicitScope && !Array.isArray(record.action_scopes)) {
    return { authorized: false, reason: 'explicit_scope_required', assurance_class: null };
  }
  if (actionType
      && record.action_scopes != null
      && (!Array.isArray(record.action_scopes) || !record.action_scopes.includes(actionType))) {
    return { authorized: false, reason: 'action_not_in_scope', assurance_class: null };
  }
  if (!meetsAssurance(record.assurance_class, requiredAssurance)) {
    return { authorized: false, reason: 'insufficient_assurance', assurance_class: record.assurance_class || null };
  }
  // Last: what refuses now is the amount alone.
  const amountRefusal = ceilingRefusal(normalizeAuthorityRecord(record), amountOf(amount), currency);
  if (amountRefusal) {
    return { authorized: false, reason: amountRefusal, assurance_class: null, amount_refused: true };
  }
  return {
    authorized: true,
    reason: 'ok',
    assurance_class: record.assurance_class || null,
    authority_id: record.authority_id,
    role: record.role || null,
  };
}

/** Registry columns the decision reads. */
export const AUTHORITY_COLUMNS = 'authority_id, role, assurance_class, action_scopes, max_amount_usd, currency, status, valid_from, valid_to, revoked_at, organization_id, subject_type, subject_ref';

/**
 * Decide from registry rows that were already read. resolveGuardAuthority()
 * reads one person's rows and calls this; a caller that has read several
 * people's rows at once calls it directly, so both decide alike.
 *
 * @param rows  one person's authorities rows in one organization, newest first
 */
export function decideGuardAuthority(
  rows: Record<string, any>[] | null | undefined,
  { organizationId, approverId, ...ctx }: AuthorityCtx & { organizationId?: string; approverId?: string } = {},
): AuthorityVerdict {
  if (!organizationId || !approverId) {
    return { authorized: false, reason: 'missing_authority_subject', assurance_class: null };
  }
  let refusal: AuthorityVerdict | null = null;
  for (const record of rows || []) {
    const verdict = evaluateAuthority(record, ctx);
    if (verdict.authorized) return verdict;
    // The newest grant gives the reason, unless another fits in all but the amount.
    if (!refusal || (verdict.amount_refused && !refusal.amount_refused)) refusal = verdict;
  }
  return refusal || {
    authorized: false,
    reason: 'no_active_authority',
    assurance_class: null,
  };
}

/**
 * Resolve a human approver's authority from the registry and decide.
 * Fails closed: no active, in-window, in-org, sufficient-assurance record => not authorized.
 *
 * @param {object} supabase  a query client
 * @param {{
 *   organizationId?: string,
 *   approverId?: string,
 *   role?: string,
 *   allowedRoles?: string[],
 *   actionType?: string,
 *   requireExplicitScope?: boolean,
 *   at?: string,
 *   requiredAssurance?: string,
 *   amount?: number|string,
 *   currency?: string
 * }} [ctx]
 */
export async function resolveGuardAuthority(
  supabase,
  ctx: AuthorityCtx & { organizationId?: string; approverId?: string } = {},
): Promise<AuthorityVerdict> {
  const { organizationId, approverId } = ctx;
  if (!organizationId || !approverId) return decideGuardAuthority([], ctx);
  const { data, error } = await supabase
    .from('authorities')
    .select(AUTHORITY_COLUMNS)
    .eq('subject_type', 'human_approver')
    .eq('subject_ref', approverId)
    .eq('organization_id', organizationId)
    .order('valid_from', { ascending: false })
    .limit(100);
  if (error) return { authorized: false, reason: 'authority_lookup_failed', assurance_class: null };
  return decideGuardAuthority(data, ctx);
}
