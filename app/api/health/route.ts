import { NextResponse } from 'next/server';

import { getAgentRecordRuntimeReadiness } from '@/lib/agent-record/runtime-readiness';
import { commitSigningProblem } from '@/lib/commit-signing-readiness';
import { logger } from '@/lib/logger.js';

export const dynamic = 'force-dynamic';

const NO_STORE_HEADERS = Object.freeze({
  'Cache-Control': 'no-store, no-cache, must-revalidate',
});

/**
 * GET /api/health
 *
 * Public application-readiness endpoint. It proves the commit signing
 * configuration, the operated Agent Record dependencies and the database RPC
 * contract without disclosing which check failed.
 */
export async function GET(): Promise<NextResponse> {
  let ready = false;
  try {
    const problem = commitSigningProblem();
    if (problem) logger.error('[health] commit signing is not ready', { problem });
    ready = !problem && (await getAgentRecordRuntimeReadiness()).ready === true;
  } catch {
    ready = false;
  }

  return NextResponse.json(
    { status: ready ? 'ready' : 'not_ready' },
    {
      status: ready ? 200 : 503,
      headers: NO_STORE_HEADERS,
    },
  );
}
