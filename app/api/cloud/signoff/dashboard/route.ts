import { NextResponse, NextRequest } from 'next/server';
import { authenticateCloudRequest } from '@/lib/cloud/auth';
import { requirePermission } from '@/lib/cloud/authorize';
import { getGuardedClient } from '@/lib/write-guard';
import { AuthUnavailableError, EP_ERRORS, epProblem } from '@/lib/errors';
import { logger } from '../../../../../lib/logger.js';

/**
 * GET /api/cloud/signoff/dashboard
 *
 * Summary dashboard data for signoff operations:
 * counts by status, recent activity, and processing metrics.
 * Requires: read permission.
 */
export async function GET(request: NextRequest) {
  try {
    const auth = await authenticateCloudRequest(request);
    if (!auth) return EP_ERRORS.UNAUTHORIZED();
    requirePermission(auth, 'read');

    const supabase = getGuardedClient();

    const [pending, completed, expired, total] = await Promise.all([
      supabase
        .from('signoff_challenges')
        .select('id', { count: 'exact', head: true })
        .eq('tenant_id', auth.tenantId)
        .eq('status', 'pending'),
      supabase
        .from('signoff_challenges')
        .select('id', { count: 'exact', head: true })
        .eq('tenant_id', auth.tenantId)
        .eq('status', 'completed'),
      supabase
        .from('signoff_challenges')
        .select('id', { count: 'exact', head: true })
        .eq('tenant_id', auth.tenantId)
        .eq('status', 'expired'),
      supabase
        .from('signoff_challenges')
        .select('id', { count: 'exact', head: true })
        .eq('tenant_id', auth.tenantId),
    ]);

    return NextResponse.json({
      summary: {
        pending: pending.count || 0,
        completed: completed.count || 0,
        expired: expired.count || 0,
        total: total.count || 0,
      },
      tenant_id: auth.tenantId,
      generated_at: new Date().toISOString(),
    });
  } catch (err) {
    if (err instanceof AuthUnavailableError) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (err.name === 'CloudAuthorizationError') {
      return epProblem(403, 'forbidden', err.message);
    }
    logger.error('[cloud/signoff/dashboard] Error:', err);
    return EP_ERRORS.INTERNAL();
  }
}
