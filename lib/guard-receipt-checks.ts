// SPDX-License-Identifier: Apache-2.0
//
// What has to hold before a guard receipt is created, at every address that creates one.
//
// POST /api/v1/trust-receipts and the finance and government prechecks
// (/api/v1/adapters/{fin,gov}/*/precheck, lib/guard-adapter.ts) create the same
// receipts for the same actions. A check that only one of them makes protects nothing:
// the caller takes the other address. So the checks live here, and both call them:
//
//   1. the organization's quorum template (lib/guard-quorum-template.ts);
//   2. the caller's own authority in the registry (lib/authority). The receipt binds
//      the answer into the signed action, so it is resolved before the action is built;
//   3. the guard policy (lib/guard-policies.ts);
//   4. a supplied quorum_policy: it never asks for fewer people than the amount needs,
//      and one that nobody could ever meet is refused, not dropped;
//   5. what the authority verdict means. The deployment decides that, never the
//      request: naming observe mode opens nothing.

import type { SupabaseClient } from '@supabase/supabase-js';
import { applyAuthorityEnforcement, AUTHORITY_ENFORCEMENT_MODES } from './authority/enforcement.js';
import { authorityBinding } from './authority/resolver.js';
import { resolveAuthority, supabaseAuthorityStore } from './authority/store.js';
import { authorityEnforcementMode, isQuorumTemplateRequired, isTierQuorumEnforced } from './env.js';
import {
  applyEnforcementMode,
  ENFORCEMENT_MODES,
  evaluateGuardPolicy,
  type GuardPolicyDecision,
  type GuardPolicyInput,
} from './guard-policies.js';
import { evaluateQuorumAgainstTemplate, resolveOrgQuorumTemplate } from './guard-quorum-template.js';
import { requiredApprovalsForTier } from './guard-tier.js';
import { logger } from './logger.js';
import { normalizeUserName } from './scim/core.js';
import { APPROVER_ID_PATTERN } from './webauthn.js';

/** An answer for epProblem(status, code, detail). */
export interface GuardRefusal {
  status: number;
  code: string;
  detail: string;
}

/** Which authority the receipt relies on, and what the deployment made of the verdict. */
export interface GuardAuthority {
  resolved: any;
  /** The fields that go into the canonical action, and so under every signature. */
  binding: any;
  enforcement: { mode: string; admissibility: string; code: string; is_critical: boolean };
}

export interface GuardReceiptFacts {
  refusal?: undefined;
  /** The policy decision before the enforcement mode was applied to it. */
  baseDecision: GuardPolicyDecision;
  decision: GuardPolicyDecision;
  authority: GuardAuthority;
}

/** The actor is the authenticated caller. A body may repeat that name, never change it. */
export function claimedActorRefusal(body: { actor_id?: unknown }, actorId: string): GuardRefusal | null {
  return body.actor_id && body.actor_id !== actorId
    ? { status: 403, code: 'actor_id_mismatch', detail: 'actor_id in request body does not match authenticated entity' }
    : null;
}

/**
 * verifyQuorum proves that a quorum is consistent with whatever policy it is handed,
 * and that policy comes from the receipt's creator. The organization's pinned template
 * binds it: a submitted quorum_policy may ask for more than the template, never for
 * less, and a template can demand a quorum.
 */
async function templateRefusal(
  supabase: SupabaseClient,
  { organizationId, actionType, quorumPolicy }: { organizationId: string; actionType: string; quorumPolicy: any },
): Promise<GuardRefusal | null> {
  const { template, error } = await resolveOrgQuorumTemplate(supabase, { organizationId, actionType });
  if (error) {
    // Only the quorum path is high-stakes enough to fail closed on. A table that is
    // not migrated yet reads as "no template", not as an error.
    return quorumPolicy ? {
      status: 503,
      code: 'quorum_template_unavailable',
      detail: 'Could not verify the submitted quorum against the organization policy template; failing closed.',
    } : null;
  }
  if (template && quorumPolicy) {
    const { ok, violations } = evaluateQuorumAgainstTemplate(quorumPolicy, template);
    return ok ? null : {
      status: 422,
      code: 'quorum_policy_below_template',
      detail: `Submitted quorum_policy is weaker than the organization template (${violations.join(', ')})`,
    };
  }
  if ((template as { quorum_required?: boolean } | null)?.quorum_required) {
    return { status: 422, code: 'quorum_required', detail: 'Organization policy requires a multi-party quorum for this action_type' };
  }
  // Hardened posture (EP_QUORUM_TEMPLATE_REQUIRED=true): no quorum receipt without a
  // template to measure it against.
  return !template && quorumPolicy && isQuorumTemplateRequired() ? {
    status: 422,
    code: 'quorum_template_missing',
    detail: 'Organization requires a pinned quorum template for quorum-gated actions, but none is configured for this action_type',
  } : null;
}

/** Why nobody could ever meet this policy, by the rules that decide later (lib/guard-approvals.ts), or null. */
function unmeetableQuorum(policy: any, creatorId: string): string | null {
  if (typeof policy !== 'object' || Array.isArray(policy)) return 'quorum_policy must be an object';
  if (!['threshold', 'ordered'].includes(policy.mode)) return 'quorum_policy.mode must be threshold or ordered';
  const seats: any[] = Array.isArray(policy.approvers) ? policy.approvers : [];
  // Only an id that can open the signoff later (webauthn-options) can approve.
  if (seats.length === 0 || !seats.every((seat) => typeof seat?.role === 'string' && seat.role.trim() !== ''
    && typeof seat.approver === 'string' && APPROVER_ID_PATTERN.test(seat.approver))) {
    return 'quorum_policy.approvers must name a role and an approver (3-128 of A-Z a-z 0-9 : _ . @ -) for every place';
  }
  // The creator of a receipt never counts as one of its approvers, and one person never
  // counts twice, whatever distinct_humans says.
  const people = new Set(seats.map((seat) => seat.approver).filter((approver) => approver !== creatorId)).size;
  return Number.isInteger(policy.required) && policy.required > 0 && policy.required <= people
    ? null
    : `quorum_policy.required must be a whole number from 1 to the number of people who can approve, here ${people}`;
}

function suppliedQuorumRefusal(
  policy: any,
  { decision, mode, creatorId }: { decision: GuardPolicyDecision; mode: string; creatorId: string },
): GuardRefusal | null {
  if (policy === undefined || policy === null) return null;
  // The value tier is a floor, like the organization's template: otherwise the creator
  // of a two-person payment could name a quorum of one. Observe mode blocks nothing by
  // amount: its receipts can be neither consumed nor signed.
  const tierFloor = requiredApprovalsForTier(decision.signoffTier);
  if (tierFloor > 1 && isTierQuorumEnforced() && mode !== ENFORCEMENT_MODES.OBSERVE
    && !(Number.isInteger(policy.required) && policy.required >= tierFloor)) {
    return {
      status: 422,
      code: 'quorum_policy_below_tier',
      detail: `This action requires ${tierFloor} different people to approve; quorum_policy.required must be at least ${tierFloor}`,
    };
  }
  const unmeetable = unmeetableQuorum(policy, creatorId);
  if (unmeetable) return { status: 422, code: 'invalid_quorum_policy', detail: unmeetable };
  // Two spellings of one name are one person, here as in approver_ids, whatever the
  // amount is. The creator may stand on the roster, where the quorum never counts them,
  // but not under another spelling, where it would.
  const names = new Set<string>([creatorId, ...policy.approvers.map((seat: any) => seat.approver)].filter((name) => typeof name === 'string'));
  return new Set([...names].map(normalizeUserName)).size < names.size ? {
    status: 422,
    code: 'approvers_not_distinct',
    detail: 'quorum_policy.approvers names one person in two spellings; different people must approve',
  } : null;
}

/**
 * Run every check a guard receipt has to pass, in one order for every address.
 *
 * `observePilot` is the one exception, and only the caller's credential can earn it:
 * a key that the server itself issued as a self-serve pilot
 * (isServerMarkedObserveScope), which can do nothing but observe. Its organization
 * starts with an empty registry, so for it a missing grant is written down and does not
 * refuse. A grant that was revoked, has expired or does not cover the action refuses
 * it too, and so does a registry that cannot be read.
 */
export async function checkGuardReceipt({
  supabase, receiptId, now, mode, policyHash, policyInput, quorumPolicy = null, observePilot = false,
}: {
  supabase: SupabaseClient;
  receiptId: string;
  now: Date;
  /** The enforcement mode, already checked to be one of ENFORCEMENT_MODES. */
  mode: string;
  policyHash: string;
  policyInput: GuardPolicyInput & { organizationId: string; actorId: string };
  quorumPolicy?: any;
  observePilot?: boolean;
}): Promise<{ refusal: GuardRefusal } | GuardReceiptFacts> {
  const { organizationId, actorId, actionType, amount, currency } = policyInput;
  const belowTemplate = await templateRefusal(supabase, { organizationId, actionType, quorumPolicy });
  if (belowTemplate) return { refusal: belowTemplate };

  // The INITIATOR's scoped authority as of now: role, scope, amount ceiling, validity,
  // revocation, delegation, policy pin. The approver's authority is resolved separately
  // when the receipt is consumed.
  const resolved = await resolveAuthority(supabaseAuthorityStore(supabase), {
    organization_id: organizationId,
    principal_id: actorId,
    action_type: actionType,
    amount: typeof amount === 'number' ? amount : undefined,
    currency: currency || undefined,
    policy_hash: policyHash,
    issued_at: now.toISOString(),
  });
  const binding = authorityBinding(resolved);

  const baseDecision = evaluateGuardPolicy({ ...policyInput, initiatorId: actorId });
  const decision = applyEnforcementMode(baseDecision, mode);
  const quorumRefusal = suppliedQuorumRefusal(quorumPolicy, { decision, mode, creatorId: actorId });
  if (quorumRefusal) return { refusal: quorumRefusal };

  // Enforcement of the verdict runs on its own axis, read from the environment. By
  // default every verdict but `authorized` refuses. An action is critical (refused once
  // enforce_critical is on) when the guard asks for a named human or any signoff.
  const missingGrant = resolved.detail === 'no_authority_record' || resolved.registry_uninitialized === true;
  const isCritical = decision.requiredAssurance === 'A' || decision.signoffRequired === true;
  const enforced = applyAuthorityEnforcement({
    verdict: resolved.verdict,
    isCritical,
    mode: observePilot && missingGrant ? AUTHORITY_ENFORCEMENT_MODES.SHADOW : authorityEnforcementMode(),
  });
  const enforcement = {
    mode: enforced.mode,
    admissibility: enforced.admissibility,
    code: enforced.code,
    is_critical: isCritical,
  };
  if (!enforced.block) return { baseDecision, decision, authority: { resolved, binding, enforcement } };

  // Record the refusal as evidence, then refuse. An authority that is unresolved or not
  // enough is not "unknown but allow".
  try {
    await supabase.from('audit_events').insert({
      event_type: 'guard.authority.denied',
      actor_id: actorId,
      actor_type: 'system',
      target_type: 'trust_receipt',
      target_id: receiptId,
      action: 'authority_deny',
      before_state: null,
      after_state: {
        organization_id: organizationId,
        action_type: actionType,
        authority_verdict: resolved.verdict,
        authority_detail: resolved.detail,
        authority_code: enforcement.code,
        authority_mode: enforcement.mode,
        authority_result_hash: binding.authority_result_hash,
        authority_registry_head: binding.authority_registry_head,
        authority_registry_epoch: binding.authority_registry_epoch,
        policy_hash: policyHash,
        is_critical: isCritical,
      },
    });
  } catch (e) {
    logger.warn('[authority] denial audit insert failed:', e?.message);
  }
  return {
    refusal: {
      status: 403,
      code: `not_admissible:${enforcement.code}`,
      detail: `Authority not admissible for this action (${resolved.verdict}); ${enforcement.mode} enforcement fails closed for critical actions.`,
    },
  };
}

/** The members of the creation record that say which authority was relied on. */
export function authorityRecord({ resolved, binding, enforcement }: GuardAuthority) {
  return {
    authority_verdict: resolved.verdict,
    authority_detail: resolved.detail,
    authority_binding: binding,
    authority_enforcement: enforcement,
  };
}

/** The member `authority` of the answer that creates a receipt. */
export function authorityAnswer({ resolved, binding, enforcement }: GuardAuthority) {
  return {
    ...binding,
    detail: resolved.detail,
    admissibility: enforcement.admissibility,
    enforcement_mode: enforcement.mode,
    is_critical: enforcement.is_critical,
  };
}
