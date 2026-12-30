import { NextResponse, NextRequest } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { authEntityId, authEntityIsOperator } from '@/lib/auth-projections.js';
import { getLineage } from '@/lib/ep-ix';
import { EP_ERRORS, epProblem } from '@/lib/errors';
import { logger } from '../../../../../lib/logger.js';

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ entityId: string }> }
): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return EP_ERRORS.UNAUTHORIZED();

    const { entityId } = await params;

    // Restrict to the authenticated entity or operators only
    if (authEntityId(auth) !== entityId && !authEntityIsOperator(auth)) {
      return EP_ERRORS.FORBIDDEN('You may only view your own entity lineage');
    }

    const result = await getLineage(entityId);
    if (result.error) return epProblem(result.status || 500, 'lineage_lookup_failed', result.error);
    return NextResponse.json(result);
  } catch (err) {
    logger.error('Lineage lookup error:', err);
    return EP_ERRORS.INTERNAL();
  }
}
