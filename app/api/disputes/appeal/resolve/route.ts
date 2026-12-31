import { NextResponse, NextRequest } from 'next/server';
import { protocolWrite, COMMAND_TYPES } from '@/lib/protocol-write';
import { recordOperatorAction, hasPermission } from '@/lib/procedural-justice';
import { EP_ERRORS, epDbError, lookupFailed, epProblem, protocolWriteProblem } from '@/lib/errors';
import { getGuardedClient } from '@/lib/write-guard';
import { authenticateOperator } from '@/lib/operator-auth';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '../../../../../lib/logger.js';

const MAX_BODY_BYTES = 64 * 1024;

/**
 * POST /api/disputes/appeal/resolve
 *
 * @operator
 * @access operator — requires operator auth. Not part of the public API.
 *
 * Operator resolves an appeal. Requires a named operator token once
 * EP_OPERATOR_KEYS is configured; legacy CRON_SECRET is migration-only.
 * appeal_upheld = original resolution stands
 * appeal_reversed = original resolution overturned, trust recomputed
 * appeal_dismissed = appeal dismissed
 */
export async function POST(request: NextRequest) {
  try {
    const opAuth = await authenticateOperator(request, { requireOperatorIdentity: true }) as {
      valid: boolean;
      operator_id?: string;
      role?: string;
      error?: string;
    };
    if (!opAuth.valid) return EP_ERRORS.UNAUTHORIZED();
    const operatorId = opAuth.operator_id || 'system';
    if (!hasPermission(opAuth.role || '', 'appeal.resolve')) {
      return epProblem(403, 'forbidden', 'Operator role lacks appeal.resolve permission');
    }

    const parsed = await readEpJson(request, MAX_BODY_BYTES);
    if (!parsed.ok) return parsed.response;
    const body = parsed.value;
    if (!body.dispute_id || !body.resolution) {
      return EP_ERRORS.BAD_REQUEST('dispute_id and resolution are required');
    }

    const supabase = getGuardedClient();

    // Fetch current state for audit
    const { data: dispute, error: disputeError } = await supabase
      .from('disputes')
      .select('status')
      .eq('dispute_id', body.dispute_id)
      .maybeSingle();

    if (lookupFailed(disputeError)) return epDbError(503, 'dispute_lookup_failed', disputeError, 'disputes/appeal/resolve');
    if (!dispute) return EP_ERRORS.NOT_FOUND('Dispute');

    const result = await protocolWrite({
      type: COMMAND_TYPES.RESOLVE_APPEAL,
      input: {
        dispute_id: body.dispute_id,
        resolution: body.resolution,
        rationale: body.rationale || null,
        operator_id: operatorId,
      },
      actor: operatorId,
    });

    if (result.error) {
      return epProblem(result.status || 500, 'appeal_resolution_failed', result.error);
    }

    // Audit trail
    await recordOperatorAction(supabase, {
      operatorId,
      operatorRole: opAuth.role || '',
      targetType: 'dispute',
      targetId: body.dispute_id,
      action: 'resolve_appeal',
      beforeState: { status: dispute.status },
      afterState: { status: body.resolution },
      reasoning: body.rationale || '',
    });

    return NextResponse.json(result);
  } catch (err) {
    logger.error('Appeal resolution error:', err);
    return protocolWriteProblem(err, 'Appeal resolution');
  }
}
