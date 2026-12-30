// SPDX-License-Identifier: Apache-2.0
// EP GovGuard + FinGuard — GET /api/v1/trust-receipts/[receiptId]/evidence
//
// Returns the full evidence packet for a receipt — assembled from the
// append-only audit_events log. Per MD §7.2, the packet includes:
// receipt id, organization, actor, auth source, action type, before/after
// hashes, policy id+hash, decision, risk flags, signoff requirement,
// approver identity, signoff timestamp, consume timestamp, replay attempts,
// immutable event timeline.
//
// Returns JSON by default. PDF export deferred to a follow-up (the JSON
// shape is the canonical evidence; PDF is a rendering of it).

import { NextRequest, NextResponse } from 'next/server';
import { authenticateGuardRequest, isCloudGuardPrincipal } from '@/lib/guard-auth.js';
import { authEntityId } from '@/lib/auth-projections.js';
import { getGuardedClient } from '@/lib/write-guard';
import { epProblem } from '@/lib/errors';
import { logger } from '@/lib/logger.js';
import {
  approvalProgress,
  describeApproval,
  evaluateReceiptApprovals,
  receiptNeedsSeveralPeople,
} from '@/lib/guard-approvals.js';
import { approvedValues, describeOutcomeReport } from '@/lib/execution/outcome-report';
import { signEvidenceReceipt } from '@/lib/guard-evidence-receipt.js';
import { findBoundSignoffDecision } from '@/lib/guard-signoff-binding.js';
import { loadReceiptAudience } from '@/lib/receipt-audience.js';
import { buildPortableSignoffDecision } from '@/lib/signoff/decision-evidence.js';
import { assertSigningKeyNotRevoked } from '@/lib/signing-key-revocations.js';
import { canReadReceipt } from '@/lib/tenant-binding';

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ receiptId: string }> }
): Promise<NextResponse> {
  try {
    const auth = await authenticateGuardRequest(request);
    if (auth.error) return epProblem(auth.status || 401, auth.code || 'unauthorized', auth.error);

    const { receiptId } = await params;
    const supabase = getGuardedClient();

    const { data: events, error } = await supabase
      .from('audit_events')
      .select('event_type, actor_id, actor_type, action, before_state, after_state, created_at')
      .eq('target_type', 'trust_receipt')
      .eq('target_id', receiptId)
      .order('created_at', { ascending: true });

    if (error) {
      logger.error('[guard] evidence fetch failed:', error);
      return epProblem(500, 'internal_error', 'Failed to load evidence');
    }
    if (!events || events.length === 0) {
      return epProblem(404, 'receipt_not_found', `Trust receipt ${receiptId} not found`);
    }

    const created = events.find((e) => e.event_type === 'guard.trust_receipt.created');
    if (!created) {
      return epProblem(500, 'corrupted_receipt', 'Receipt missing creation event');
    }
    const base = created.after_state;
    if (isCloudGuardPrincipal(auth)) {
      const permissions = Array.isArray(auth.permissions) ? auth.permissions : [];
      const mayReadReceipts = permissions.includes('admin')
        || permissions.includes('receipt.evidence');
      const mayReadOwnApproval = permissions.includes('approval_request')
        && base.action_type === 'large_payment_release'
        && created.actor_id === authEntityId(auth);
      if (!mayReadReceipts && !mayReadOwnApproval) {
        return epProblem(404, 'receipt_not_found', `Trust receipt ${receiptId} not found`);
      }
    }

    // Evidence confidentiality: the packet exposes approver identity, amounts,
    // policy, and the full timeline. Organization membership alone is not
    // authority; require creator ownership or receipt.evidence/admin. Mismatch
    // remains 404 so callers cannot enumerate receipt existence.
    if (!canReadReceipt(
      auth,
      { organizationId: base.organization_id, creatorActorId: created.actor_id },
      'receipt.evidence',
    )) {
      return epProblem(404, 'receipt_not_found', `Trust receipt ${receiptId} not found`);
    }

    const signoffEvents = events.filter((e) => e.event_type.startsWith('guard.signoff.'));
    const consumed = events.find((e) => e.event_type === 'guard.trust_receipt.consumed');
    const approved = findBoundSignoffDecision(events, created, 'guard.signoff.approved');
    const rejected = findBoundSignoffDecision(events, created, 'guard.signoff.rejected');
    const replays = events.filter((e) => e.event_type === 'guard.trust_receipt.replay_attempt');
    // The same function decides here, at consume and in every status answer
    // whether the recorded approvals meet what the receipt requires.
    const approval = await evaluateReceiptApprovals(supabase, { created, events });

    // The receipt's decision, not one person's. When several people must
    // approve, one approval decides nothing yet, and a rejection by any of them
    // does. A single signoff has exactly one terminal decision; if a corrupt or
    // imported timeline carries both outcomes, do not choose one.
    const severalPeople = receiptNeedsSeveralPeople(base);
    const decidedBy = severalPeople
      ? rejected || (approval.satisfied ? approval.counted[0] : null)
      : approved || rejected;
    const contradictory = !severalPeople && approved && rejected;
    const decisionEvidence = decidedBy && !contradictory
      ? buildPortableSignoffDecision(decidedBy)
      : null;

    // ── Signed, offline-verifiable receipt (EP-RECEIPT-v1) ───────────────
    // When the receipt has reached a terminal positive state (approved /
    // consumed) AND carries the canonical action it must sign over, mint a
    // signed { document, public_key } pair — the SAME shape the public demo
    // endpoint serves, consumable by @emilia-protocol/verify's verifyReceipt()
    // / examples/executor_approval_gate.py with NO trust in this server. signEvidenceReceipt
    // returns null for any receipt it cannot honestly sign (pending, denied,
    // rejected, expired, missing signed material, or fewer approvals than the
    // receipt requires — for a two-person receipt also when the deployment does
    // not enforce the second person at consume); in that case we keep
    // returning the existing unsigned ep-guard-evidence-v1 packet below and
    // fabricate nothing. The same goes for a signature under a revoked key, which
    // nobody may accept. The signed payload also says for whom the receipt is.
    // That is the account that CREATED it, not the one that reads it here.
    let audience: string | null = null;
    let signed: ReturnType<typeof signEvidenceReceipt> = null;
    try {
      audience = await loadReceiptAudience(supabase, created);
      signed = signEvidenceReceipt({
        receiptId,
        base,
        approved: approved || null,
        rejected: rejected || null,
        consumed: consumed || null,
        issuedAt: created.created_at,
        approval,
        audience,
      });
      if (signed) await assertSigningKeyNotRevoked(signed.document.signature.key_id);
    } catch (e) {
      // Never let signing failure break evidence retrieval — degrade to the
      // unsigned packet. Log so SIEM sees a key/material problem.
      logger.warn('[guard] evidence signing failed:', e?.message);
      signed = null;
    }

    return NextResponse.json({
      // When present, these two fields let a relying party verify the receipt
      // OFFLINE — Ed25519 over the canonical EP-RECEIPT-v1 payload — without
      // trusting this endpoint. Absent (null) when the receipt is not yet in a
      // signable state; the rest of the packet remains the tamper-evident
      // audit-log view it has always been.
      document: signed?.document ?? null,
      public_key: signed?.public_key ?? null,
      signed: Boolean(signed),
      verify_with: '@emilia-protocol/verify',
      receipt_id: receiptId,
      organization_id: base.organization_id,
      // The value a checker of this receipt has to be set to (option `audience`).
      audience,
      actor: {
        id: created.actor_id,
        type: created.actor_type,
        auth_source: 'authenticated_session',
      },
      action: {
        type: base.action_type,
        action_hash: base.action_hash,
        before_state_hash: base.before_state_hash,
        after_state_hash: base.after_state_hash,
        approved_values: approvedValues(base.execution_binding),
      },
      policy: {
        id: base.policy_id,
        hash: base.policy_hash,
        decision: base.decision,
        observed_decision: base.observed_decision ?? null,
        enforcement_mode: base.enforcement_mode,
      },
      signoff: {
        required: base.signoff_required,
        // How many different people the receipt requires, how many approvals
        // count so far, and everyone who gave one. Until the count is met the
        // receipt has no decision: the members below stay null.
        ...approvalProgress(approval),
        approvals: approval.counted.map((event) => ({
          ...describeApproval(event),
          decision_evidence: buildPortableSignoffDecision(event),
        })),
        approver_id: decidedBy?.actor_id || null,
        recorded_decision: decidedBy ? (decidedBy === rejected ? 'denied' : 'approved') : null,
        // `decision` is populated only when the terminal outcome is itself
        // present in portable, device-signed evidence. Callers that only need
        // the operator's audit view can inspect recorded_decision explicitly.
        decision: decisionEvidence?.decision || null,
        approved_at: (decidedBy !== rejected && decidedBy?.created_at) || null,
        rejected_at: rejected?.created_at || null,
        decision_evidence_signed: Boolean(decisionEvidence),
        // Class-A approvals and denials use the same portable EP-SIGNOFF-v1
        // shape. Verify `decision_evidence.signoff` with an independently
        // pinned approver key; a key carried by the presenter is not authority.
        decision_evidence: decisionEvidence,
        events: signoffEvents.map((e) => ({
          event_type: e.event_type,
          actor_id: e.actor_id,
          at: e.created_at,
        })),
      },
      consume: {
        consumed_at: consumed?.after_state?.consumed_at || null,
        consumed_by_system: consumed?.after_state?.consumed_by_system || null,
        execution_reference_id: consumed?.after_state?.execution_reference_id || null,
      },
      // What was reported to have run. Null while nobody has reported, which says
      // nothing about whether the action ran.
      execution: describeOutcomeReport(events, base.execution_binding),
      replay_attempts: replays.length,
      timeline: events.map((e) => ({
        timestamp: e.created_at,
        event: e.event_type,
        actor_id: e.actor_id,
        action: e.action,
      })),
      issued_at: created.created_at,
      expires_at: base.expires_at,
      // Evidence packet is plaintext JSON for now. PDF export is a rendering
      // concern — the JSON above IS the canonical evidence and is itself
      // tamper-evident via the underlying audit_events immutability triggers.
      format: 'application/json',
      schema_version: 'ep-guard-evidence-v1',
    });
  } catch (err) {
    logger.error('[guard] GET evidence error:', err);
    return epProblem(500, 'internal_error', 'Evidence fetch failed');
  }
}
