// SPDX-License-Identifier: Apache-2.0
// EP GovGuard + FinGuard — POST /api/v1/trust-receipts/[receiptId]/consume
//
// One-time consume of a trust receipt. Per MD §6.3 and §12.2 invariants:
//   - receipt must exist
//   - receipt must not already be consumed
//   - receipt must not be expired
//   - action_hash at consume MUST match action_hash at issuance
//   - if signoff_required, signoff status must be 'approved'
//
// Idempotency / atomicity is provided by inserting the consume audit event
// inside a single transaction that also checks the prior consume sentinel.

import { NextRequest, NextResponse } from 'next/server';
import { authenticateGuardRequest, isCloudGuardPrincipal } from '@/lib/guard-auth.js';
import { authEntityId } from '@/lib/auth-projections.js';
import { getGuardedClient } from '@/lib/write-guard';
import { epProblem } from '@/lib/errors';
import { logger } from '@/lib/logger.js';
import { evaluateReceiptApprovals } from '@/lib/guard-approvals.js';
import { isTierQuorumEnforced } from '@/lib/env';
import { canMutateReceipt } from '@/lib/tenant-binding.js';
import { readLimitedJson } from '@/lib/http/body-limit';

const RECEIPT_ID_PATTERN = /^tr_[a-f0-9]{32}$/;
const MAX_TRUST_RECEIPT_CONSUME_BYTES = 32 * 1024;

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ receiptId: string }> }
): Promise<NextResponse> {
  try {
    const auth = await authenticateGuardRequest(request);
    if (auth.error) return epProblem(auth.status || 401, auth.code || 'unauthorized', auth.error);

    const { receiptId } = await params;
    if (!RECEIPT_ID_PATTERN.test(receiptId || '')) {
      return epProblem(400, 'invalid_receipt_id', 'receipt_id must match tr_<32-hex>');
    }

    const parsed = await readLimitedJson(request, MAX_TRUST_RECEIPT_CONSUME_BYTES, { invalidValue: {} } as any);
    if (!parsed.ok) {
      const failure = parsed as { ok: false; status: number; code: string; detail: string };
      return epProblem(failure.status, failure.code, failure.detail);
    }
    const body = (parsed as { ok: true; value: any }).value;

    if (!body.action_hash) {
      return epProblem(400, 'missing_action_hash', 'action_hash is required');
    }
    if (!body.executing_system) {
      return epProblem(400, 'missing_executing_system', 'executing_system is required');
    }

    const supabase = getGuardedClient();

    // ── Load full timeline (source of truth) ──────────────────────────────
    const { data: events, error: eventsErr } = await supabase
      .from('audit_events')
      .select('event_type, actor_id, after_state, created_at')
      .eq('target_type', 'trust_receipt')
      .eq('target_id', receiptId)
      .order('created_at', { ascending: true });

    if (eventsErr) {
      logger.error('[guard] consume: load events failed:', eventsErr);
      return epProblem(500, 'internal_error', 'Failed to load receipt');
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
      const mayConsumeReceipts = permissions.includes('admin')
        || permissions.includes('receipt.consume');
      const mayConsumeOwnApproval = permissions.includes('approval_request')
        && base.action_type === 'large_payment_release'
        && created.actor_id === authEntityId(auth);
      if (!mayConsumeReceipts && !mayConsumeOwnApproval) {
        return epProblem(404, 'receipt_not_found', `Trust receipt ${receiptId} not found`);
      }
    }
    if (base.action_type === 'policy_rollout') {
      return epProblem(
        409,
        'policy_rollout_activation_required',
        'Policy rollout receipts may be consumed only by the atomic policy activation endpoint',
      );
    }

    // Tenant scoping (IDOR): consume is a mutation and must be at least as
    // tightly scoped as read/evidence. An org-bound caller may consume only
    // its own org's receipt; an unbound transitional caller may consume only
    // its own created receipt. Mismatch => 404 to avoid receipt enumeration.
    if (!canMutateReceipt(auth, {
      organizationId: base.organization_id,
      creatorActorId: created.actor_id,
    }, 'receipt.consume')) {
      return epProblem(404, 'receipt_not_found', `Trust receipt ${receiptId} not found`);
    }

    // Observe receipts are telemetry, not authority artifacts. The monitored
    // action may proceed outside Gate during a rollout, but this endpoint must
    // never turn an observed (possibly hard-denied) verdict into an authorized
    // consume record.
    if (base.enforcement_mode === 'observe') {
      return epProblem(
        409,
        'observe_receipt_not_authority',
        'Observe-mode receipts record policy telemetry and cannot be consumed as authorization',
      );
    }

    // ── Invariant checks (per MD §12.2) ──────────────────────────────────
    const alreadyConsumed = events.some((e) => e.event_type === 'guard.trust_receipt.consumed');
    if (alreadyConsumed) {
      return epProblem(409, 'receipt_already_consumed', 'Receipt has already been consumed');
    }

    const expiresAtMs = Date.parse(base.expires_at);
    if (!Number.isFinite(expiresAtMs) || expiresAtMs <= Date.now()) {
      return epProblem(410, 'receipt_expired', 'Receipt has expired');
    }

    if (base.action_hash !== body.action_hash) {
      return epProblem(
        409,
        'action_hash_mismatch',
        'action_hash at consume does not match action_hash at issuance',
      );
    }

    // ── Approval requirement ─────────────────────────────────────────────
    // One person, two people for the "dual" value tier, or a satisfied quorum.
    // lib/guard-approvals.ts decides, and the evidence route and every status
    // answer ask the same function. The two-person tier is enforced here unless
    // the deployment opted out (EP_TIER_QUORUM_ENFORCE=false).
    const approval = await evaluateReceiptApprovals(supabase, {
      created,
      events,
      consume: { tierEnforced: isTierQuorumEnforced() },
    });
    if (approval.refusal) {
      return epProblem(approval.refusal.status, approval.refusal.code, approval.refusal.detail);
    }

    // ── Record consume event (append-only) ───────────────────────────────
    const { data: consumed, error: insertErr } = await supabase.rpc(
      'consume_trust_receipt_authorized',
      {
        p_receipt_id: receiptId,
        p_action_hash: body.action_hash,
        p_actor_id: authEntityId(auth),
        p_organization_id: base.organization_id,
        p_executing_system: body.executing_system,
        p_execution_reference_id: body.execution_reference_id || null,
        p_registry_bindings: approval.registryBindings,
        p_authority_facts: approval.authorityFacts,
      },
    );

    if (insertErr) {
      // Postgres unique_violation (SQLSTATE 23505) on the
      // guard_receipt_consume_once partial unique index means another
      // request raced this one and won. Return 409 (the receipt has
      // already been consumed) instead of 500.
      if (insertErr.code === '23505'
          || String(insertErr.message || '').includes('trust_receipt_already_consumed')) {
        return epProblem(409, 'receipt_already_consumed', 'Receipt has already been consumed');
      }
      if (String(insertErr.message || '').includes('trust_receipt_expired')) {
        return epProblem(410, 'receipt_expired', 'Receipt has expired');
      }
      if (String(insertErr.message || '').includes('trust_receipt_signoff_rejected')) {
        return epProblem(403, 'signoff_rejected', 'Receipt signoff was rejected');
      }
      if (String(insertErr.message || '').includes('trust_receipt_registry_facts_invalid')) {
        return epProblem(
          403,
          'registry_facts_changed',
          'Approver credential or authority changed before consume committed',
        );
      }
      if (String(insertErr.message || '').includes('tenant_execution_suspended')) {
        return epProblem(
          423,
          'organization_suspended',
          'The organization-wide panic control is active; no pending receipt may execute.',
        );
      }
      if (String(insertErr.message || '').includes('tenant_panic_invalidated_receipt')) {
        return epProblem(
          409,
          'receipt_invalidated_by_panic',
          'This receipt predates an organization-wide panic event and cannot be reactivated.',
        );
      }
      logger.error('[guard] consume: audit insert failed:', insertErr);
      return epProblem(500, 'internal_error', 'Failed to record consume');
    }
    const consumedAt = consumed?.consumed_at || new Date().toISOString();

    return NextResponse.json({
      receipt_id: receiptId,
      status: 'consumed',
      consumed_at: consumedAt,
      consumed_by_system: body.executing_system,
      execution_reference_id: body.execution_reference_id || null,
    });
  } catch (err) {
    logger.error('[guard] POST consume error:', err);
    return epProblem(500, 'internal_error', 'Consume failed');
  }
}
