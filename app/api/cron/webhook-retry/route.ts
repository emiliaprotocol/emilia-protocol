/**
 * GET /api/cron/webhook-retry
 *
 * @license Apache-2.0
 * @internal
 * @access cron — requires operator auth (CRON_SECRET or per-operator token).
 *
 * Sends failed webhook deliveries again when they are due, and gives them up
 * after the last attempt (docs/api/WEBHOOKS.md, "Retry Policy"). Runs may
 * overlap. Wired in vercel.json to run every five minutes.
 */

import { NextResponse, NextRequest } from 'next/server';
import { epProblem } from '@/lib/errors';
import { authenticateOperator } from '@/lib/operator-auth';
import { retryFailedDeliveries } from '@/lib/cloud/webhooks';
import { logger } from '@/lib/logger';

export const dynamic = 'force-dynamic';
export const maxDuration = 60;

export async function GET(request: NextRequest) {
  const auth = await authenticateOperator(request, {
    // Unattended scheduler: there is no named human behind a cron tick, so
    // this route declares its opt-out from the named-operator default rather
    // than inheriting it by silence. It takes no trust-changing action and
    // reads no role from the result.
    requireOperatorIdentity: false,
  });
  if (!auth.valid) {
    return epProblem(401, 'unauthorized', auth.error || 'Unauthorized');
  }
  try {
    const result = await retryFailedDeliveries();
    return NextResponse.json({ ok: true, ...result });
  } catch (err) {
    logger.error('webhook retry cron: failed', { error: err.message });
    return epProblem(500, 'webhook_retry_failed', 'webhook retry run failed');
  }
}
