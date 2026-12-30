// SPDX-License-Identifier: Apache-2.0
// EP GovGuard + FinGuard — do the recorded approvals meet what a receipt requires?
//
// A receipt requires no approval, one person, two people (signoff_tier "dual")
// or a quorum (quorum_policy). This module is the only place that decides
// whether that requirement is met:
//
//   POST .../consume    answers the verdict's refusal;
//   GET  .../evidence   signs a receipt only when the verdict is satisfied;
//   every status answer says "approved" only when the verdict is satisfied, and
//                       before that how many of how many people approved.
//
// An approval counts only when it answers a request of the receipt's creator,
// comes from somebody other than the creator where several people are needed,
// carries the assurance the receipt requires (the device signature is checked
// again against a live, enrolled key), and its approver holds a live authority.
//
// Reading the registry (loadApprovalFacts) is separate from deciding
// (decideReceiptApprovals): a list of receipts costs a few queries, not a few
// for each receipt, and both decide alike.

import { logger } from './logger.js';
import { POLICY_ROLLOUT_ACTION_TYPE, POLICY_ROLLOUT_APPROVER_ROLES } from './cloud/policy-rollout-authorization.js';
import { AUTHORITY_COLUMNS, decideGuardAuthority, resolveGuardAuthority, type AuthorityVerdict } from './guard-authority.js';
import { evaluateQuorumAgainstTemplate, resolveOrgQuorumTemplate } from './guard-quorum-template.js';
import {
  boundSignoffDecisionEvents,
  eventEffectiveTime,
  findBoundSignoffDecision,
  type GuardAuditEvent,
} from './guard-signoff-binding.js';
import { deriveSignoffUserVerification } from './guard-signoff-uv.js';
import { requiredApprovalsForTier } from './guard-tier.js';
import { normalizeUserName } from './scim/core.js';
import { decisionsToMembers } from './signoff/attestation-members.js';
import { quorumGate } from './signoff/quorum-session.js';
import { getRpConfig } from './webauthn.js';

type Row = Record<string, any>;

/** What POST /consume answers while the requirement is not met. */
export interface ApprovalRefusal {
  status: number;
  code: string;
  detail: string;
}

export interface ApprovalVerdict {
  satisfied: boolean;
  /** How many different people the receipt requires; 0 when it needs none. */
  required: number;
  /** The guard.signoff.approved events that count, one per person, oldest first. */
  counted: GuardAuditEvent[];
  /** Why the requirement is not met; null when it is. */
  refusal: ApprovalRefusal | null;
  /** True when the registry could not be read: "not met" then means "not known". */
  undetermined: boolean;
  /** The authority and credential tuples the consume transaction locks and re-checks. */
  registryBindings: Row[];
  authorityFacts: Row | null;
}

/** One receipt's creation event together with the events of its timeline. */
export interface ReceiptTimeline {
  created: GuardAuditEvent;
  events: GuardAuditEvent[];
}

interface RegistryRead {
  rows: Row[];
  error: unknown;
  /** The client threw instead of returning an error. */
  thrown?: boolean;
}

/** The registry rows one or more timelines are judged against. */
export interface ApprovalFacts {
  credentials: RegistryRead;
  authorities: RegistryRead;
  /** The organization's quorum template for each action type with a quorum receipt. */
  quorumTemplates: Map<unknown, { template?: Row | null; error?: string }>;
}

/** No registry was read: no approval counts. */
export const NO_APPROVAL_FACTS: ApprovalFacts = Object.freeze({
  credentials: { rows: [], error: null },
  authorities: { rows: [], error: null },
  quorumTemplates: new Map(),
});

const CREDENTIAL_COLUMNS = 'organization_id, approver_id, credential_id, public_key_spki, key_class, valid_from, valid_to, revoked_at';
// The database API takes the ids in the address of the request, and returns at
// most 1000 rows without saying when it stops early. One credential id is one
// row; one person can hold many grants, of which the newest 100 decide.
const CREDENTIALS_PER_QUERY = 50;
const GRANTS_PER_PERSON = 100;
const PEOPLE_PER_QUERY = 10;

/** True when the creation record asks for at least one person's approval. */
export function receiptNeedsApproval(base: Row | null | undefined): boolean {
  return Boolean(base?.signoff_required || base?.quorum_policy) || needsTwoPeople(base);
}

/**
 * True when the first recorded approval alone says nothing: the receipt needs
 * two people, or a quorum whose own rule decides.
 */
export function receiptNeedsSeveralPeople(base: Row | null | undefined): boolean {
  return Boolean(base?.quorum_policy) || needsTwoPeople(base);
}

function needsTwoPeople(base: Row | null | undefined): boolean {
  return requiredApprovalsForTier(base?.signoff_tier) > 1;
}

/** Who sits on a quorum's roster, and in which role. */
function rosterRoles(policy: Row | null | undefined): Map<string, string> {
  return new Map(
    (Array.isArray(policy?.approvers) ? policy.approvers : [])
      .filter((entry: any) => entry?.approver && entry?.role)
      .map((entry: any) => [entry.approver, entry.role]),
  );
}

/** How many people a stored quorum policy asks for. A malformed policy can never be met. */
function quorumSize(policy: Row): number {
  if (Number.isInteger(policy.required) && policy.required > 0) return policy.required;
  return Math.max(1, Array.isArray(policy.approvers) ? policy.approvers.length : 1);
}

/** How many different people a receipt requires, by its own creation record. */
export function approvalsRequiredBy(base: Row | null | undefined, twoPeople = needsTwoPeople(base)): number {
  return Math.max(
    base?.quorum_policy ? quorumSize(base.quorum_policy) : Number(Boolean(base?.signoff_required)),
    twoPeople ? requiredApprovalsForTier(base?.signoff_tier) : 0,
  );
}

/** Every name an approval may be known under; the decision picks one of them. */
function approverNames({ actor_id: actorId, after_state: decision }: GuardAuditEvent): unknown[] {
  return [decision?.approver_id, decision?.context?.approver, actorId];
}

type RegistryAnswer = { data: Row[] | null; error: unknown };

/**
 * One person's grants must not push another person's out of a shared page. A
 * full page may have stopped before somebody's grants, so it is read again one
 * person at a time, as many rows for each of them as decide.
 */
async function readGrants(
  people: string[],
  query: (page: string[], limit: number) => PromiseLike<RegistryAnswer>,
): Promise<RegistryAnswer> {
  const limit = GRANTS_PER_PERSON * people.length;
  const shared = await query(people, limit);
  if (shared.error || people.length < 2 || (shared.data || []).length < limit) return shared;
  const each = await Promise.all(people.map((person) => query([person], GRANTS_PER_PERSON)));
  return {
    data: each.flatMap((answer) => answer.data || []),
    error: each.find((answer) => answer.error)?.error || null,
  };
}

async function readByIds(
  label: string,
  ids: string[],
  idsPerQuery: number,
  query: (page: string[]) => PromiseLike<RegistryAnswer>,
): Promise<RegistryRead> {
  const pages: string[][] = [];
  for (let start = 0; start < ids.length; start += idsPerQuery) {
    pages.push(ids.slice(start, start + idsPerQuery));
  }
  try {
    const answers = await Promise.all(pages.map((page) => query(page)));
    const failed = answers.find((answer) => answer.error);
    if (failed) logger.error(`[guard] approvals: ${label} load failed:`, failed.error);
    return { rows: answers.flatMap((answer) => answer.data || []), error: failed?.error || null };
  } catch (error) {
    logger.error(`[guard] approvals: ${label} load threw:`, error);
    return { rows: [], error, thrown: true };
  }
}

/**
 * What one person's grant has to cover for their approval of this receipt to
 * count. A policy rollout is consumed by its own activation step, which accepts
 * two roles and needs an explicit scope; it is judged by that rule here as well.
 * Other actions keep accepting Class-A grants that predate action_scopes.
 */
function askedOfGrant(
  base: Row,
  approverId: string | null,
  role: unknown,
  requiredAssurance: string | undefined,
  at: Date,
): Parameters<typeof decideGuardAuthority>[1] {
  const isRollout = base.action_type === POLICY_ROLLOUT_ACTION_TYPE;
  return {
    organizationId: base.organization_id,
    approverId: approverId || undefined,
    role: isRollout ? undefined : (role as string) || undefined,
    allowedRoles: isRollout ? [...POLICY_ROLLOUT_APPROVER_ROLES] : undefined,
    requiredAssurance,
    actionType: base.action_type || undefined,
    requireExplicitScope: isRollout,
    at: at.toISOString(),
    amount: base.canonical_action?.amount,
    currency: base.canonical_action?.currency,
  };
}

/** Read the registry rows needed to judge these timelines of one organization. */
export async function loadApprovalFacts(
  supabase: any,
  organizationId: string | null | undefined,
  timelines: ReceiptTimeline[],
): Promise<ApprovalFacts> {
  const needing = timelines.filter(({ created }) => receiptNeedsApproval(created?.after_state));
  const approvals = needing.flatMap(({ created, events }) => (
    boundSignoffDecisionEvents(events, created, 'guard.signoff.approved')
  ));
  const distinct = (values: unknown[]) => [...new Set(values.filter(Boolean))] as string[];
  const credentialIds = distinct(approvals.map((event) => event.after_state?.webauthn?.credential_id));
  const people = organizationId ? distinct(approvals.flatMap(approverNames)) : [];
  const [credentials, authorities] = await Promise.all([
    readByIds('credential', credentialIds, CREDENTIALS_PER_QUERY, (ids) => supabase
      .from('approver_credentials')
      .select(CREDENTIAL_COLUMNS)
      .eq('organization_id', organizationId)
      .in('credential_id', ids)),
    readByIds('authority', people, PEOPLE_PER_QUERY, (ids) => readGrants(ids, (page, limit) => supabase
      .from('authorities')
      .select(AUTHORITY_COLUMNS)
      .eq('subject_type', 'human_approver')
      .eq('organization_id', organizationId)
      .in('subject_ref', page)
      .order('valid_from', { ascending: false })
      .limit(limit))),
  ]);

  const quorumTemplates: ApprovalFacts['quorumTemplates'] = new Map();
  for (const { created } of needing) {
    const base = created.after_state || {};
    if (!base.quorum_policy || quorumTemplates.has(base.action_type)) continue;
    quorumTemplates.set(base.action_type, await resolveOrgQuorumTemplate(supabase, {
      organizationId: organizationId || undefined,
      actionType: base.action_type,
    }));
  }
  return { credentials, authorities, quorumTemplates };
}

/**
 * Decide whether the recorded approvals meet the receipt's whole requirement.
 *
 * A receipt that was already consumed is judged as of the moment it was
 * consumed: approvals recorded later do not count, and a key or authority
 * revoked later still does. What was approved then stays approved. Consume
 * always applies the one-person rule in full, so for a receipt that needs one
 * person the consumption itself settles the question.
 */
export function decideReceiptApprovals({ created, events, facts, now = new Date(), consume }: ReceiptTimeline & {
  facts: ApprovalFacts;
  now?: Date;
  /**
   * Passed only by the consume route, which applies the two-person tier when
   * the deployment enforces it and the receipt names no quorum. Everything that
   * states or signs an approval leaves this out: a receipt whose policy asked
   * for two people says two, whatever the switch.
   */
  consume?: { tierEnforced: boolean };
}): ApprovalVerdict {
  const base: Row = created?.after_state || {};
  const quorumPolicy = base.quorum_policy || null;
  const twoPeople = needsTwoPeople(base)
    && (!consume || (consume.tierEnforced && Boolean(base.signoff_required) && !quorumPolicy));
  const required = approvalsRequiredBy(base, twoPeople);
  const verdict = (over: Partial<ApprovalVerdict>): ApprovalVerdict => ({
    satisfied: false,
    required,
    counted: [],
    refusal: null,
    undetermined: false,
    registryBindings: [],
    authorityFacts: null,
    ...over,
  });
  const refuse = (status: number, code: string, detail: string, counted: GuardAuditEvent[] = []) => verdict({
    refusal: { status, code, detail },
    counted,
    undetermined: Boolean(facts.credentials.error || facts.authorities.error),
  });

  // A client that throws ends the consume request with its own error. Everywhere
  // else an unreadable registry is an answer: not known, so not approved.
  const rethrow = (read: RegistryRead) => { if (consume && read.thrown) throw read.error; };

  if (required === 0) return verdict({ satisfied: true });
  if (findBoundSignoffDecision(events, created, 'guard.signoff.rejected')) {
    return verdict({ refusal: { status: 403, code: 'signoff_rejected', detail: 'Receipt signoff was rejected' } });
  }

  const consumed = (events || []).find((event) => event.event_type === 'guard.trust_receipt.consumed');
  const asOf = eventEffectiveTime(consumed, 'consumed_at');
  const at = asOf ?? now.getTime();
  const approvals = boundSignoffDecisionEvents(events, created, 'guard.signoff.approved').filter((event) => {
    if (asOf === null) return true;
    const decidedAt = eventEffectiveTime(event, 'decided_at');
    return decidedAt !== null && decidedAt <= asOf;
  });
  const revokedLater = (row: Row) => asOf !== null && Date.parse(row.revoked_at) > asOf;
  const initiatorId = created.actor_id || null;
  const { rpID, origin } = getRpConfig();
  const relyingParty = { mode: 'relying-party' as const, rpId: rpID, allowedOrigins: [origin] };

  // The enrolled key behind an approval: this organization's, this approver's,
  // Class A, inside its window and not revoked.
  const liveCredential = (credentialId: unknown, approverId: string | null): Row | null => {
    const credential = facts.credentials.rows.find((row) => row.credential_id === credentialId);
    const validFrom = Date.parse(credential?.valid_from || '');
    const validTo = credential?.valid_to == null ? null : Date.parse(credential.valid_to);
    return credential
      && credential.organization_id === base.organization_id
      && credential.approver_id === approverId
      && credential.key_class === 'A'
      && typeof credential.public_key_spki === 'string'
      && credential.public_key_spki.length > 0
      && Number.isFinite(validFrom)
      && validFrom <= at
      && (validTo === null || (Number.isFinite(validTo) && validTo > at))
      && (credential.revoked_at == null || revokedLater(credential))
      ? credential
      : null;
  };
  // key_class 'A' is a label the approve route wrote. The property is the
  // user-verification flag inside the bytes the approver's device signed.
  const verifiedAssertion = (decision: Row | null | undefined, credential: Row | null) => deriveSignoffUserVerification({
    decision,
    approverPublicKeySpki: credential?.public_key_spki ?? undefined,
    expectedActionHash: base.action_hash,
    ...relyingParty,
  });
  // A grant as it stood when the receipt was consumed. A ceiling keeps no
  // history: consume applied the one of that day, so a later one is not asked.
  const asItWas = (row: Row): Row => (asOf === null ? row : {
    ...row,
    max_amount_usd: null,
    ...(row.revoked_at && revokedLater(row)
      ? { revoked_at: null, status: row.status === 'revoked' ? 'active' : row.status }
      : {}),
  });
  // Credentials prove control; the registry proves permission. Fail closed when
  // no authority is registered, too.
  const authorityOf = (approverId: string | null, role: unknown, requiredAssurance?: string): AuthorityVerdict => {
    if (facts.authorities.error) {
      return { authorized: false, reason: 'authority_lookup_failed', assurance_class: null };
    }
    return decideGuardAuthority(
      facts.authorities.rows
        .filter((row) => row.subject_ref === approverId)
        .slice(0, GRANTS_PER_PERSON)
        .map(asItWas),
      askedOfGrant(base, approverId, role, requiredAssurance, new Date(at)),
    );
  };
  // One of several people. The refusal names those whose authority fell short.
  const fellShort = new Map<string, string>();
  const memberAuthority = (approverId: string, role: unknown): AuthorityVerdict => {
    const authority = authorityOf(approverId, role, 'A');
    if (!authority.authorized) fellShort.set(approverId, authority.reason);
    return authority;
  };

  if (quorumPolicy) {
    // ── A quorum (EP-QUORUM-v1) ────────────────────────────────────────────
    // The stored policy must still meet the organization's template: this
    // catches a template tightened after issuance, or a policy that reached the
    // timeline by a path other than the create route. A real store fault fails
    // closed. A consumed receipt met the template of its day; templates keep no
    // history, so a later one says nothing about it.
    if (asOf === null) {
      const pinned = facts.quorumTemplates.get(base.action_type);
      if (!pinned || pinned.error) {
        return { ...refuse(
          503,
          'quorum_template_unavailable',
          'Could not verify the receipt quorum against the organization policy template; failing closed.',
        ), undetermined: true };
      }
      const comparison = evaluateQuorumAgainstTemplate(quorumPolicy, pinned.template);
      if (!comparison.ok) {
        return refuse(
          403,
          'quorum_policy_below_template',
          `Receipt quorum_policy is weaker than the organization template (${comparison.violations.join(', ')})`,
        );
      }
    }

    // Only roster members count, and never the initiator: the approve routes
    // refuse self-approval, and dropping it here too keeps the decision closed
    // if one ever reached the timeline another way.
    const roleByApprover = rosterRoles(quorumPolicy);
    const candidates = approvals.flatMap((event) => {
      const decision = event.after_state;
      const approverId = decision?.approver_id || decision?.context?.approver || null;
      return approverId && approverId !== initiatorId && roleByApprover.has(approverId)
        ? [{ event, decision: decision as Row, approverId, credentialId: decision?.webauthn?.credential_id || null }]
        : [];
    });
    if (facts.credentials.error && candidates.some(({ credentialId }) => credentialId)) {
      return refuse(503, 'quorum_credential_unavailable', 'Could not re-verify quorum credentials; failing closed.');
    }
    const registryBindings: Row[] = [];
    const seats: { event: GuardAuditEvent; approverId: string; member: Row }[] = [];
    for (const { event, decision, approverId, credentialId } of candidates) {
      const credential = liveCredential(credentialId, approverId);
      if (!credential) continue;
      const role = roleByApprover.get(approverId);
      const authority = memberAuthority(approverId, role);
      if (authority.reason === 'authority_lookup_failed') {
        return refuse(503, 'quorum_authority_unavailable', 'Could not re-verify quorum approver authority; failing closed.');
      }
      if (!authority.authorized || !authority.authority_id) continue;
      registryBindings.push({
        authority_id: String(authority.authority_id),
        approver_id: approverId,
        role,
        credential_id: credentialId,
        required_assurance: 'A',
      });
      const [member] = decisionsToMembers(quorumPolicy, [decision], { [credentialId]: credential });
      if (member) seats.push({ event, approverId, member });
    }
    // The same fail-closed predicate the cross-language conformance suite covers:
    // distinct humans, roles, order, window, action binding, signatures.
    const gate = quorumGate(quorumPolicy, base.action_hash, seats.map((seat) => seat.member), relyingParty);
    const counted = onePerPerson(seats.filter((seat, index) => (
      gate.members[index]?.valid === true && seat.member.signoff.context.action_hash === base.action_hash
    )), twoPeople);
    if (!gate.satisfied) {
      const failed = Object.entries(gate.checks || {}).filter(([, ok]) => ok === false).map(([name]) => name);
      return refuse(
        403,
        'quorum_not_satisfied',
        `Receipt requires a satisfied multi-party quorum before consume${failed.length ? ` (failing: ${failed.join(', ')})` : ''}${notCounted(fellShort)}`,
        counted,
      );
    }
    if (twoPeople && counted.length < required) return refuse(...missingPeople(counted.length, required, fellShort), counted);
    return verdict({ satisfied: true, counted, registryBindings });
  }

  // ── One named person, or two for the "dual" value tier ─────────────────────
  const approved = approvals[0] || null;
  if (approved && asOf !== null && !twoPeople && !consume) {
    return verdict({ satisfied: true, counted: [approved] });
  }
  // Two DIFFERENT people, each with a user-verified Class-A signature and an
  // authority of their own. The receipt itself may ask for less than Class A;
  // the value tier does not. See docs/gov-readiness/ASSURANCE-TIER-ENFORCEMENT.md.
  const people = new Map<string, { event: GuardAuditEvent; binding: Row }>();
  const candidates = !twoPeople ? [] : approvals.filter((event) => (
    event.after_state?.approver_id
    && event.after_state.approver_id !== initiatorId
    && event.after_state.key_class === 'A'
    && event.after_state.webauthn?.credential_id
  ));
  for (const event of candidates) {
    const decision = event.after_state as Row;
    const credential = people.has(decision.approver_id)
      ? null
      : liveCredential(decision.webauthn.credential_id, decision.approver_id);
    if (!credential || !verifiedAssertion(decision, credential).verified) continue;
    const authority = memberAuthority(decision.approver_id, decision.role);
    if (!authority.authorized || !authority.authority_id) continue;
    people.set(decision.approver_id, {
      event,
      binding: {
        authority_id: String(authority.authority_id),
        approver_id: decision.approver_id,
        role: decision.role || null,
        credential_id: decision.webauthn.credential_id,
        required_assurance: 'A',
      },
    });
  }
  const counted = [...people.values()].map(({ event }) => event);

  if (!approved) return refuse(403, 'signoff_required', 'Receipt requires signoff before consume');
  const decision = approved.after_state;
  if (base.required_assurance === 'A' && (decision?.key_class || 'C') !== 'A') {
    return refuse(403, 'insufficient_assurance', 'Receipt requires a Class-A WebAuthn/passkey signoff before consume', counted);
  }
  const approverId = decision?.approver_id || approved.actor_id || null;
  const credentialId = decision?.webauthn?.credential_id || null;
  if (base.required_assurance === 'A') {
    let credential: Row | null = null;
    if (credentialId) {
      rethrow(facts.credentials);
      if (facts.credentials.error) {
        return refuse(500, 'internal_error', 'Failed to load approver credential for signoff verification', counted);
      }
      credential = liveCredential(credentialId, approverId);
      if (!credential) {
        return refuse(
          403,
          'credential_invalid',
          'The Class-A approver credential is not active, valid, and owned by the recorded approver',
          counted,
        );
      }
    }
    const assertion = verifiedAssertion(decision, credential);
    if (!assertion.verified) {
      return refuse(
        403,
        'insufficient_assurance',
        `Class-A signoff does not carry a verified WebAuthn user-verification signal (${assertion.reason})`,
        counted,
      );
    }
  }
  rethrow(facts.authorities);
  const authority = authorityOf(approverId, decision?.role, base.required_assurance || undefined);
  if (!authority.authorized) {
    return refuse(403, 'authority_invalid', `Approver authority check failed: ${authority.reason}`, counted);
  }
  if (!authority.authority_id) {
    return refuse(403, 'authority_invalid', 'Approver authority has no stable registry identifier', counted);
  }
  const authorityFacts = {
    authority_id: authority.authority_id || null,
    assurance_class: authority.assurance_class || null,
    authority_check: authority.reason,
    // Re-derived above from the signed bytes (only for Class A).
    user_verification: base.required_assurance === 'A' ? 'verified' : null,
  };
  if (!twoPeople) {
    return verdict({
      satisfied: true,
      counted: [approved],
      registryBindings: [{
        authority_id: String(authority.authority_id),
        approver_id: approverId,
        role: decision?.role || null,
        credential_id: base.required_assurance === 'A' ? credentialId : null,
        required_assurance: base.required_assurance || 'C',
      }],
      authorityFacts,
    });
  }

  if (facts.credentials.error && candidates.length > 0) {
    rethrow(facts.credentials);
    return refuse(503, 'dual_credential_unavailable', 'Could not re-verify dual-authorization credentials; failing closed.', counted);
  }
  if (people.size < required) return refuse(...missingPeople(people.size, required, fellShort), counted);
  return verdict({
    satisfied: true,
    counted,
    registryBindings: [...people.values()].map(({ binding }) => binding),
    authorityFacts: { ...authorityFacts, tier: 'dual', distinct_approvers: people.size },
  });
}

/**
 * Why this person's approval would not count for the amount of the action, or
 * null. For the step before they sign. Only the amount is asked about: anything
 * else that is missing can still be registered before the receipt is consumed.
 * An unreadable registry refuses nothing here, because consume decides.
 */
export async function approverAmountRefusal(supabase: any, base: Row, approverId: string): Promise<string | null> {
  const role = rosterRoles(base.quorum_policy).get(approverId);
  const assurance = receiptNeedsSeveralPeople(base) ? 'A' : base.required_assurance || undefined;
  try {
    const verdict = await resolveGuardAuthority(supabase, askedOfGrant(base, approverId, role, assurance, new Date()));
    return verdict.amount_refused ? verdict.reason : null;
  } catch (error) {
    logger.error('[guard] approvals: authority load before signing threw:', error);
    return null;
  }
}

/** Load what is needed and decide, for one receipt. */
export async function evaluateReceiptApprovals(
  supabase: any,
  { created, events, now, consume }: ReceiptTimeline & { now?: Date; consume?: { tierEnforced: boolean } },
): Promise<ApprovalVerdict> {
  const facts = await loadApprovalFacts(supabase, created?.after_state?.organization_id, [{ created, events }]);
  return decideReceiptApprovals({ created, events, facts, now, consume });
}

function missingPeople(present: number, required: number, fellShort: Map<string, string>): [number, string, string] {
  return [
    403,
    'dual_authorization_required',
    `This value tier requires dual authorization: ${present} of ${required} distinct valid Class-A approvals present${notCounted(fellShort)}`,
  ];
}

/** Whose approval did not count for lack of authority, and why. */
function notCounted(fellShort: Map<string, string>): string {
  if (fellShort.size === 0) return '';
  return `; not counted: ${[...fellShort].map(([approverId, reason]) => `${approverId} (${reason})`).join(', ')}`;
}

/**
 * One approval for each person. Where the value tier asks for two different
 * people, two spellings of one name ("Alice@corp", "alice@corp") are one.
 */
function onePerPerson(
  seats: { event: GuardAuditEvent; approverId: string }[],
  spellingsAreOne: boolean,
): GuardAuditEvent[] {
  const byPerson = new Map<string, GuardAuditEvent>();
  for (const { event, approverId } of seats) {
    const person = spellingsAreOne ? normalizeUserName(approverId) : approverId;
    if (!byPerson.has(person)) byPerson.set(person, event);
  }
  return [...byPerson.values()];
}

/** One counted approval, as answers and signed receipts state it. */
export function describeApproval(event: GuardAuditEvent) {
  return {
    approver_id: approverNames(event).find(Boolean) as string | undefined ?? null,
    approved_at: event.created_at || event.after_state?.decided_at || null,
    // Honest assurance tier: 'A' = the approver's own device key, 'C' = recorded by the operator.
    approver_key_class: event.after_state?.key_class || null,
  };
}

/** "n of m people approved", as every status answer states it. */
export function approvalProgress(verdict: ApprovalVerdict) {
  return {
    approvals_required: verdict.required,
    approvals_counted: verdict.counted.length,
    // The code the consume step would answer now; null when nothing is missing.
    approval_refusal: verdict.undetermined ? 'approver_registry_unavailable' : verdict.refusal?.code ?? null,
  };
}
