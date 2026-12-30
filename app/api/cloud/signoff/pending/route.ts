import { NextResponse, NextRequest } from 'next/server';
import { authenticateCloudRequest } from '@/lib/cloud/auth';
import { requirePermission } from '@/lib/cloud/authorize';
import { getGuardedClient } from '@/lib/write-guard';
import { AuthUnavailableError, epDbError, EP_ERRORS, epProblem } from '@/lib/errors';
import { logger } from '../../../../../lib/logger.js';

/**
 * GET /api/cloud/signoff/pending?limit=50&offset=0
 *
 * List signoff challenges that are pending (awaiting attestation).
 * Requires: read permission.
 */
export async function GET(request: NextRequest) {
  try {
    const auth = await authenticateCloudRequest(request);
    if (!auth) return EP_ERRORS.UNAUTHORIZED();
    requirePermission(auth, 'read');

    const url = new URL(request.url);
    const limit = Math.min(Math.max(1, parseInt(url.searchParams.get('limit') || '50', 10) || 50), 200);
    const rawOffset = parseInt(url.searchParams.get('offset') || '0', 10);
    const offset = Number.isFinite(rawOffset) && rawOffset >= 0 ? rawOffset : 0;

    const supabase = getGuardedClient();

    const { data: challenges, error, count } = await supabase
      .from('signoff_challenges')
      .select('*', { count: 'exact' })
      .eq('tenant_id', auth.tenantId)
      .in('status', ['challenge_issued', 'challenge_viewed'])
      .gt('expires_at', new Date().toISOString())
      .order('created_at', { ascending: false })
      .range(offset, offset + limit - 1);

    if (error) {
      logger.error('[cloud/signoff/pending] Query error:', error);
      return epDbError(500, 'signoff_pending_query_failed', error, 'cloud/signoff/pending');
    }

    return NextResponse.json({
      challenges: challenges || [],
      total: count || 0,
      offset,
      limit,
      tenant_id: auth.tenantId,
    });
  } catch (err) {
    if (err instanceof AuthUnavailableError) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (err.name === 'CloudAuthorizationError') {
      return epProblem(403, 'forbidden', err.message);
    }
    logger.error('[cloud/signoff/pending] Error:', err);
    return EP_ERRORS.INTERNAL();
  }
}
