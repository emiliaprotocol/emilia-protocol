import { NextRequest, NextResponse } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { authEntityDbId } from '@/lib/auth-projections.js';
import { getGuardedClient } from '@/lib/write-guard';
import { EP_ERRORS, epDbError, lookupFailed, epProblem } from '@/lib/errors';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '../../../../../lib/logger.js';

const MAX_BODY_BYTES = 256 * 1024;

/**
 * POST /api/needs/[id]/complete
 *
 * Mark a claimed need as completed and provide the output.
 * Only the entity that claimed the need can complete it.
 *
 * Auth: Bearer ep_live_...
 *
 * Body: {
 *   output_data: { ... }  // the result of fulfilling the need
 * }
 */
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) {
      return epProblem(401, 'unauthorized', auth.error);
    }

    const { id } = await params;
    const parsed = await readEpJson(request, MAX_BODY_BYTES, {});
    if (!parsed.ok) return parsed.response;
    const body = parsed.value;
    const supabase = getGuardedClient();

    // Fetch the need
    const { data: need, error: fetchError } = await supabase
      .from('needs')
      .select('*')
      .eq('need_id', id)
      .maybeSingle();

    if (lookupFailed(fetchError)) return epDbError(503, 'need_lookup_failed', fetchError, 'needs/complete');
    if (!need) {
      return epProblem(404, 'need_not_found', 'Need not found');
    }

    if (need.status !== 'claimed' && need.status !== 'in_progress') {
      return epProblem(409, 'need_wrong_state', `Need is ${need.status}, cannot complete`);
    }

    // Only the claiming entity can complete
    if (need.claimed_by !== authEntityDbId(auth)) {
      return epProblem(403, 'not_claimant', 'Only the claiming entity can complete this need');
    }

    const { data: completed, error: updateError } = await supabase
      .from('needs')
      .update({
        status: 'completed',
        output_data: body.output_data || null,
        completed_at: new Date().toISOString(),
      })
      .eq('id', need.id)
      .select()
      .single();

    if (updateError) {
      logger.error('Need complete error:', updateError);
      return epProblem(500, 'completion_failed', 'Failed to complete need');
    }

    return NextResponse.json({
      need: {
        need_id: completed.need_id,
        status: completed.status,
        completed_at: completed.completed_at,
      },
      message: 'Need completed. The requesting entity can now rate you via /api/needs/{id}/rate',
    });
  } catch (err) {
    logger.error('Need complete error:', err);
    return epProblem(500, 'internal_error', 'Internal server error');
  }
}
