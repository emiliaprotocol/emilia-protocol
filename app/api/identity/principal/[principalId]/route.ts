import { NextResponse, NextRequest } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { authEntityId, authEntityIsOperator } from '@/lib/auth-projections.js';
import { getPrincipal } from '@/lib/ep-ix';
import { EP_ERRORS, epProblem } from '@/lib/errors';
import { logger } from '../../../../../lib/logger.js';

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ principalId: string }> }
): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return EP_ERRORS.UNAUTHORIZED();

    const { principalId } = await params;

    // Restrict to the authenticated principal or operators only
    if (authEntityId(auth) !== principalId && !authEntityIsOperator(auth)) {
      return EP_ERRORS.FORBIDDEN('You may only view your own principal record');
    }

    const result = await getPrincipal(principalId);
    if (result.status === 503) return epProblem(503, 'principal_lookup_failed', result.error);
    if (result.error) return EP_ERRORS.NOT_FOUND('Principal');

    return NextResponse.json(result);
  } catch (err) {
    logger.error('Principal lookup error:', err);
    return EP_ERRORS.INTERNAL();
  }
}
