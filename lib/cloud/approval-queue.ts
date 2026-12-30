// SPDX-License-Identifier: Apache-2.0
// Tenant-scoped audit_events read model for fixed high-risk payment approvals.
// The service-role client bypasses RLS, so receipt ownership is established
// before timeline loading and re-checked while replaying every response.

import type { SupabaseClient } from '@supabase/supabase-js';
import {
  approvalProgress,
  decideReceiptApprovals,
  loadApprovalFacts,
  NO_APPROVAL_FACTS,
  type ApprovalFacts,
  type ReceiptTimeline,
} from '../guard-approvals.js';
import { decisionMatchesRequest, findBoundSignoffDecision } from '../guard-signoff-binding.js';

/** Minimal logger surface this module actually calls; callers may pass any logger. */
interface ApprovalQueueLogger {
  warn?: (...args: unknown[]) => void;
}

/** One person asked to approve, and what that person decided. */
export interface ApprovalReview {
  approver_id: string | null;
  approver_role: string | null;
  signoff_id: string | null;
  review_path: string | null;
  decision: 'approved' | 'rejected' | null;
  decided_at: string | null;
}

/**
 * Console-safe projection of a single fixed high-risk payment approval.
 *
 * `status` is about the whole requirement: "approved" only when the consume
 * step would accept the approvals. A two-person payment with one approval is
 * "pending", approvals_counted 1 of approvals_required 2. `reviews` lists
 * everyone who was asked; signoff_id, approver_id and review_path point at the
 * person still to decide, or at the deciding one.
 */
export interface ApprovalQueueEntry {
  receipt_id: string;
  action_hash: string | null;
  action_caid: string | null;
  action_type: string;
  amount: number | null;
  currency: string | null;
  counterparty_name: string | null;
  target_resource_id: string | null;
  payment_destination_hash: string | null;
  created_at: string | null;
  expires_at: string | null;
  status: 'pending' | 'consumed' | 'rejected' | 'approved' | 'expired';
  signoff_id: string | null;
  approver_id: string | null;
  approver_role: string | null;
  required_assurance: string | null;
  profile_digest: string | null;
  review_path: string | null;
  consumed_at: string | null;
  decision_at: string | null;
  approvals_required: number;
  approvals_counted: number;
  approval_refusal: string | null;
  reviews: ApprovalReview[];
}

// Up to seven events for a consumed two-person receipt, for 100 receipts. The
// database API returns at most 1000 rows.
export const APPROVAL_EVENT_LIMIT = 1000;
export const APPROVAL_RECEIPT_LIMIT = 100;
export const APPROVAL_ACTION_TYPE = 'large_payment_release';

const CLOUD_KEY_PREFIX = 'ep:cloud-key:';

/** @param {unknown} value @returns {value is string} */
function validTenantId(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 256;
}

function isCloudKeyCreator(value) {
  return typeof value === 'string'
    && value.startsWith(CLOUD_KEY_PREFIX)
    && value.length > CLOUD_KEY_PREFIX.length;
}

function safeString(value) {
  return typeof value === 'string' ? value : null;
}

function safeNumber(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function timestamp(value) {
  if (value instanceof Date) return value.getTime();
  if (typeof value === 'number') return value;
  return Date.parse(value);
}

function creatorBoundRequests(events, createdEvent) {
  const actionHash = safeString(createdEvent?.after_state?.action_hash);
  if (!actionHash) return [];
  return (events || []).filter((event) => (
    event?.event_type === 'guard.signoff.requested'
    && event.actor_id === createdEvent?.actor_id
    && safeString(event.after_state?.signoff_id)
    && safeString(event.after_state?.action_hash) === actionHash
  ));
}

function intendedApprover(requestState) {
  return safeString(requestState?.approver_id)
    || safeString(requestState?.quorum?.approver_id);
}

function reviewPath(signoffId: string | null) {
  return signoffId ? `/signoff/${encodeURIComponent(signoffId)}` : null;
}

interface QueueTimeline extends ReceiptTimeline {
  receiptId: string;
  requestEvents: any[];
  consumed: any | null;
}

/**
 * The timelines this tenant may see, one per receipt. Requests, decisions and
 * the consume record are narrowed to the creator's requests and the created
 * action hash before anything is decided from an overbroad response.
 */
function queueTimelines(events, allowedReceiptIds, tenantId): QueueTimeline[] {
  if (!validTenantId(tenantId)) return [];
  const allowed = new Set(Array.isArray(allowedReceiptIds) ? allowedReceiptIds : []);
  const byReceipt = new Map();
  for (const event of events || []) {
    const receiptId = event?.target_id;
    if (!allowed.has(receiptId)) continue;
    if (!byReceipt.has(receiptId)) byReceipt.set(receiptId, []);
    byReceipt.get(receiptId).push(event);
  }

  const timelines: QueueTimeline[] = [];
  for (const [receiptId, receiptEvents] of byReceipt) {
    const eventsAsc = [...receiptEvents]
      .sort((a, b) => String(a?.created_at).localeCompare(String(b?.created_at)));
    const created = eventsAsc.find((event) => (
      event?.event_type === 'guard.trust_receipt.created'
      && event.after_state?.organization_id === tenantId
      && event.after_state?.action_type === APPROVAL_ACTION_TYPE
      && isCloudKeyCreator(event.actor_id)
    ));
    if (!created) continue;
    const requestEvents = creatorBoundRequests(eventsAsc, created);
    if (requestEvents.length === 0) continue;
    const actionHash = safeString(created.after_state?.action_hash);
    const consumed = eventsAsc.find((event) => (
      event?.event_type === 'guard.trust_receipt.consumed'
      && safeString(event.after_state?.action_hash) === actionHash
    )) || null;
    timelines.push({
      receiptId,
      created,
      requestEvents,
      consumed,
      events: [
        created,
        ...requestEvents,
        ...eventsAsc.filter((event) => (
          event?.event_type === 'guard.signoff.approved'
          || event?.event_type === 'guard.signoff.rejected'
        )),
        ...(consumed ? [consumed] : []),
      ],
    });
  }
  return timelines;
}

/**
 * Replay tenant-owned audit timelines into a console-safe approval projection.
 *
 * @param {Array<object>} events
 * @param {Array<string>} allowedReceiptIds
 * @param {string} tenantId
 * @param {Date|string|number} [now]
 * @param {ApprovalFacts} [facts] - the registry rows the approvals are judged
 *   against; without them no approval counts
 */
export function replayApprovalQueue(
  events,
  allowedReceiptIds,
  tenantId,
  now: Date | string | number = Date.now(),
  facts: ApprovalFacts = NO_APPROVAL_FACTS,
) {
  const nowMs = timestamp(now);
  const requests: ApprovalQueueEntry[] = [];
  for (const { receiptId, created, requestEvents, consumed, events: timeline } of (
    queueTimelines(events, allowedReceiptIds, tenantId)
  )) {
    const rejected = findBoundSignoffDecision(timeline, created, 'guard.signoff.rejected');
    const approved = findBoundSignoffDecision(timeline, created, 'guard.signoff.approved');
    const approval = decideReceiptApprovals({
      created,
      events: timeline,
      facts,
      now: Number.isFinite(nowMs) ? new Date(nowMs) : undefined,
    });

    const base = created.after_state || {};
    const reviews: ApprovalReview[] = requestEvents.map(({ after_state: state }) => {
      const decision = timeline.find((event) => (
        event.event_type !== 'guard.signoff.requested'
        && event.event_type.startsWith('guard.signoff.')
        && decisionMatchesRequest(event, state)
      ));
      const signoffId = safeString(state?.signoff_id);
      return {
        approver_id: intendedApprover(state) || safeString(decision?.after_state?.approver_id) || safeString(decision?.actor_id),
        approver_role: safeString(state?.quorum?.role) || safeString(decision?.after_state?.approver_role),
        signoff_id: signoffId,
        review_path: reviewPath(signoffId),
        decision: decision
          ? (decision.event_type === 'guard.signoff.approved' ? 'approved' : 'rejected')
          : null,
        decided_at: decision ? safeString(decision.created_at) : null,
      };
    });

    // The decision that settled the receipt: a rejection, or the approval that
    // completed the requirement. One of two approvals settles nothing.
    const complete = approved && approval.satisfied;
    const decisionEvent = rejected
      || (complete ? approval.counted.at(-1) || approved : null)
      || (consumed ? approved : null);
    const canonicalAction = base.canonical_action && typeof base.canonical_action === 'object'
      && !Array.isArray(base.canonical_action)
      ? base.canonical_action
      : {};
    const review = reviews.find((entry) => (
      decisionEvent ? entry.signoff_id === decisionEvent.after_state?.signoff_id : entry.decision === null
    )) || reviews[0];
    const requestState = requestEvents.find((event) => (
      event.after_state?.signoff_id === review.signoff_id
    ))?.after_state || {};
    const expiresAt = safeString(requestState.expires_at) || safeString(base.expires_at);
    const expiresAtMs = timestamp(expiresAt);

    let status: ApprovalQueueEntry['status'] = 'pending';
    if (consumed) status = 'consumed';
    else if (rejected) status = 'rejected';
    else if (complete) status = 'approved';
    else if (!Number.isFinite(expiresAtMs) || !Number.isFinite(nowMs) || expiresAtMs <= nowMs) {
      status = 'expired';
    }

    requests.push({
      receipt_id: receiptId,
      action_hash: safeString(base.action_hash),
      action_caid: safeString(canonicalAction.action_caid),
      action_type: APPROVAL_ACTION_TYPE,
      amount: safeNumber(base.amount) ?? safeNumber(canonicalAction.amount),
      currency: safeString(base.currency) || safeString(canonicalAction.currency),
      counterparty_name: safeString(base.counterparty_name)
        || safeString(canonicalAction.counterparty_name),
      target_resource_id: safeString(base.target_resource_id)
        || safeString(canonicalAction.target_resource_id),
      payment_destination_hash: safeString(base.payment_destination_hash)
        || safeString(canonicalAction.payment_destination_hash),
      created_at: safeString(created.created_at),
      expires_at: expiresAt,
      status,
      signoff_id: review.signoff_id,
      approver_id: review.approver_id,
      approver_role: review.approver_role,
      required_assurance: safeString(requestState.required_assurance)
        || safeString(base.required_assurance),
      profile_digest: safeString(base.profile_digest)
        || safeString(base.mapping_profile_digest),
      review_path: review.review_path,
      consumed_at: consumed
        ? safeString(consumed.after_state?.consumed_at) || safeString(consumed.created_at)
        : null,
      decision_at: decisionEvent ? safeString(decisionEvent.created_at) : null,
      ...approvalProgress(approval),
      reviews,
    });
  }

  requests.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  return requests;
}

/**
 * @param {object} [opts]
 * @param {*} [opts.supabase]
 * @param {string} [opts.tenantId]
 * @param {*} [opts.log]
 * @param {Date|string|number} [opts.now]
 */
export async function loadTenantApprovalQueue({
  supabase,
  tenantId,
  log,
  now = Date.now(),
}: {
  supabase?: SupabaseClient;
  tenantId?: string;
  log?: ApprovalQueueLogger;
  now?: Date | string | number;
} = {}) {
  if (!supabase || typeof supabase.from !== 'function') {
    return { approvals: [], error: 'Approval storage unavailable.' };
  }
  if (!validTenantId(tenantId)) {
    return { approvals: [], error: 'Tenant scope is required.' };
  }

  try {
    const { data: createdEvents, error: createdError } = await supabase
      .from('audit_events')
      .select('target_id')
      .eq('event_type', 'guard.trust_receipt.created')
      .contains('after_state', { organization_id: tenantId })
      .eq('after_state->>action_type', APPROVAL_ACTION_TYPE)
      .like('actor_id', `${CLOUD_KEY_PREFIX}%`)
      .order('created_at', { ascending: false })
      .limit(APPROVAL_RECEIPT_LIMIT);
    if (createdError) {
      log?.warn?.('[approval queue] tenant receipt lookup failed:', createdError.message);
      return { approvals: [], error: createdError.message };
    }

    const receiptIds = [...new Set((createdEvents || [])
      .map((event) => event?.target_id)
      .filter((id) => typeof id === 'string' && id.length > 0))];
    if (receiptIds.length === 0) return { approvals: [], error: null };

    const { data: events, error: eventError } = await supabase
      .from('audit_events')
      .select('event_type, target_id, actor_id, after_state, created_at')
      .like('event_type', 'guard.%')
      .in('target_id', receiptIds)
      .order('created_at', { ascending: false })
      .limit(APPROVAL_EVENT_LIMIT);
    if (eventError) {
      log?.warn?.('[approval queue] tenant timeline lookup failed:', eventError.message);
      return { approvals: [], error: eventError.message };
    }

    // The same few queries whatever the number of receipts. A list that cannot
    // tell whether an approval counts is not shown.
    const facts = await loadApprovalFacts(
      supabase,
      tenantId,
      queueTimelines(events, receiptIds, tenantId),
    );
    if (facts.credentials.error || facts.authorities.error) {
      return { approvals: [], error: 'Approver registry unavailable.' };
    }
    return {
      approvals: replayApprovalQueue(events, receiptIds, tenantId, now, facts),
      error: null,
    };
  } catch (error) {
    log?.warn?.('[approval queue] query threw:', error?.message);
    return { approvals: [], error: 'Approval queue query failed.' };
  }
}

export default loadTenantApprovalQueue;
