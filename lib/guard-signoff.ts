// SPDX-License-Identifier: Apache-2.0
// EP GovGuard + FinGuard — shared signoff decision handler.
//
// Extracted from app/api/v1/signoffs/[signoffId]/approve/route.js so the
// /reject sibling can re-use it via a lib/ import rather than reaching
// across to a sibling route.js. Importing from a sibling route file works
// today but isn't a documented Next.js App Router contract — moving the
// shared handler to lib/ removes the load-bearing assumption.
//
// Critical invariants enforced (per MD §5.2 + §12.2):
//   - approver MUST NOT be the initiator (self-approval guard)
//   - approval MUST bind to the EXACT action_hash issued at receipt creation
//   - approval MUST NOT be reusable for a different action
//   - approval expires per the request's expires_at; expired approvals fail
//   - approval cannot be repeated (one-shot per signoff)

import { NextResponse } from 'next/server';
import { authenticateRequest, authEntityId } from './supabase.js';
import { getGuardedClient } from './write-guard.js';
import { EP_ERRORS, epProblem } from './errors.js';
import { logger } from './logger.js';
import { readLimitedJson } from './http/body-limit.js';

const MAX_SIGNOFF_DECISION_BYTES = 32 * 1024;

/**
 * Handle a signoff approve / reject decision. Used by both
 * /api/v1/signoffs/[signoffId]/approve and /reject — the difference is the
 * `decision` argument ('approved' or 'rejected') and the audit event type
 * that gets emitted.
 *
 * @param {Request} request - the Next.js Request
 * @param {{signoffId: string} | Promise<{signoffId: string}>} params
 * @param {'approved' | 'rejected'} decision
 */
export async function handleSignoffDecision(request, params, decision) {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return epProblem(401, 'unauthorized', auth.error);

    const { signoffId } = await params;
    const parsed = await readLimitedJson(request, MAX_SIGNOFF_DECISION_BYTES, /** @type {*} */ ({ invalidValue: {} }));
    if (!parsed.ok) return epProblem(parsed.status, parsed.code, parsed.detail);
    const body = parsed.value;

    if (!body.approved_action_hash) {
      return epProblem(400, 'missing_action_hash', 'approved_action_hash is required');
    }

    const supabase = getGuardedClient();

    // Filter by signoff_id at the SQL layer rather than scanning every
    // `guard.signoff.requested` event in JS. The previous query was a
    // full-table scan over the requested-event partition; at any volume
    // this is a DoS vector. The `->>` path operator extracts the JSONB
    // value and Supabase routes it as a server-side filter.
    const { data: requests, error: reqErr } = await supabase
      .from('audit_events')
      .select('target_id, actor_id, after_state, created_at')
      .eq('event_type', 'guard.signoff.requested')
      .eq('after_state->>signoff_id', signoffId)
      .limit(1);

    if (reqErr) {
      logger.error('[guard] signoff decision: load requests failed:', reqErr);
      return epProblem(500, 'internal_error', 'Failed to load signoff request');
    }

    const requestEvent = (requests || [])[0];
    if (!requestEvent) {
      return epProblem(404, 'signoff_not_found', `Signoff ${signoffId} not found`);
    }

    const receiptId = requestEvent.target_id;
    const initiatorId = requestEvent.after_state.initiator_id;
    const expectedApproverId = requestEvent.after_state.approver_id
      || requestEvent.after_state.quorum?.approver_id
      || null;
    const expectedActionHash = requestEvent.after_state.action_hash;
    const requiredAssurance = requestEvent.after_state.required_assurance || null;
    const expiresAt = requestEvent.after_state.expires_at;

    // SoD on string identities. The old `auth.entity === initiatorId` compared
    // the entity ROW OBJECT to a string — always false, so this guard never
    // fired. authEntityId() makes the comparison real.
    const approverEntityId = authEntityId(auth);
    if (approverEntityId === initiatorId) {
      return epProblem(
        403,
        'self_approval_forbidden',
        'Approver cannot be the initiator of the signoff request',
      );
    }
    if (!expectedApproverId) {
      return epProblem(
        409,
        'approver_not_bound',
        'Signoff request is missing an intended approver and cannot be safely decided',
      );
    }
    if (approverEntityId !== expectedApproverId) {
      return epProblem(
        403,
        'approver_mismatch',
        'Authenticated approver does not match the approver bound to this signoff request',
      );
    }

    if (body.approved_action_hash !== expectedActionHash) {
      return epProblem(
        409,
        'action_hash_mismatch',
        'approved_action_hash does not match the receipt-issued action_hash',
      );
    }
    if (requiredAssurance === 'A') {
      return epProblem(
        403,
        'insufficient_assurance',
        'This receipt requires a Class-A WebAuthn/passkey decision; bearer-key approval or rejection is not sufficient',
      );
    }

    if (new Date(expiresAt) < new Date()) {
      return epProblem(410, 'signoff_expired', 'Signoff approval window has expired');
    }

    const { data: receiptEvents, error: eventsErr } = await supabase
      .from('audit_events')
      .select('event_type, after_state')
      .eq('target_type', 'trust_receipt')
      .eq('target_id', receiptId)
      .in('event_type', ['guard.trust_receipt.created', 'guard.signoff.approved', 'guard.signoff.rejected']);
    if (eventsErr) {
      logger.error('[guard] signoff decision: load receipt failed:', eventsErr);
      return epProblem(500, 'internal_error', 'Failed to load receipt');
    }
    // As in lib/webauthn-signoff.ts: an observe receipt is telemetry and never approved.
    const created = (receiptEvents || []).find((e) => e.event_type === 'guard.trust_receipt.created');
    if (created?.after_state?.enforcement_mode === 'observe') {
      return epProblem(409, 'observe_receipt_not_authority', 'Observe-mode receipts record policy telemetry and cannot be approved');
    }

    const alreadyDecided = (receiptEvents || []).some(
      (e) => e.after_state?.signoff_id === signoffId,
    );
    if (alreadyDecided) {
      return epProblem(409, 'signoff_already_decided', 'Signoff has already been decided');
    }

    const decidedAt = new Date().toISOString();
    const { error: insertErr } = await supabase.from('audit_events').insert({
      event_type: `guard.signoff.${decision}`,
      actor_id: approverEntityId,
      actor_type: 'principal',
      target_type: 'trust_receipt',
      target_id: receiptId,
      action: decision,
      before_state: { signoff_status: 'pending' },
      after_state: {
        signoff_id: signoffId,
        approver_id: approverEntityId,
        approved_action_hash: body.approved_action_hash,
        comment: typeof body.comment === 'string' ? body.comment.slice(0, 500) : null,
        decided_at: decidedAt,
        // Honest labeling per the EP draft §5.1: this path authenticates the
        // approver by bearer EP API key and the server records the decision —
        // operator-custodied assurance, key_class C. The WebAuthn path
        // (/approve-webauthn) records key_class A with the device assertion.
        key_class: 'C',
      },
    });

    if (insertErr) {
      // Postgres unique_violation (SQLSTATE 23505) on
      // guard_signoff_decided_once means another approver/rejecter raced
      // this one. Return 409 — the signoff has already been decided.
      if (insertErr.code === '23505') {
        return epProblem(409, 'signoff_already_decided', 'Signoff has already been decided');
      }
      logger.error('[guard] signoff decision: audit insert failed:', insertErr);
      return epProblem(500, 'internal_error', 'Failed to record signoff decision');
    }

    return NextResponse.json({
      signoff_id: signoffId,
      receipt_id: receiptId,
      decision,
      approver_id: approverEntityId,
      decided_at: decidedAt,
    });
  } catch (err) {
    logger.error('[guard] signoff decision error:', err);
    return epProblem(500, 'internal_error', 'Signoff decision failed');
  }
}
