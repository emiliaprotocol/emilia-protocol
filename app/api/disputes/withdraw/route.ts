import { NextResponse, NextRequest } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { authEntityDbId, authEntityId } from '@/lib/auth-projections.js';
import { protocolWrite, COMMAND_TYPES } from '@/lib/protocol-write';
import { EP_ERRORS, protocolWriteProblem } from '@/lib/errors';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '../../../../lib/logger.js';

const MAX_BODY_BYTES = 32 * 1024;

/**
 * POST /api/disputes/withdraw
 *
 * Withdraw an open dispute. Only the filer can withdraw.
 */
export async function POST(request: NextRequest): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return EP_ERRORS.UNAUTHORIZED();

    const parsed = await readEpJson(request, MAX_BODY_BYTES);
    if (!parsed.ok) return parsed.response;
    const body = parsed.value;
    if (!body.dispute_id) {
      return EP_ERRORS.BAD_REQUEST('dispute_id is required');
    }

    const result = await protocolWrite({
      type: COMMAND_TYPES.WITHDRAW_DISPUTE,
      input: {
        dispute_id: body.dispute_id,
        withdrawer_id: authEntityDbId(auth),
      },
      actor: authEntityId(auth),
    });

    if (result.error) {
      return NextResponse.json({ error: result.error }, { status: result.status || 500 });
    }

    return NextResponse.json(result);
  } catch (err) {
    logger.error('Dispute withdrawal error:', err);
    return protocolWriteProblem(err, 'Dispute withdrawal');
  }
}
