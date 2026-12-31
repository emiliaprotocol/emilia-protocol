// SPDX-License-Identifier: Apache-2.0
// EMILIA Protocol — GET /api/delegations/[delegationId]/verify

import { NextResponse, NextRequest } from 'next/server';
import { EPError, verifyDelegation } from '@/lib/delegation';
import { EP_ERRORS, epProblem } from '@/lib/errors';
import { logger } from '../../../../../lib/logger.js';

export async function GET(request: NextRequest, { params }: { params: Promise<{ delegationId: string }> }) {
  try {
    const { delegationId } = await params;
    const url = new URL(request.url);
    const actionType = url.searchParams.get('action_type') || null;

    const result = await verifyDelegation(delegationId, actionType);
    return NextResponse.json(result);
  } catch (err) {
    if (err instanceof EPError) return epProblem(err.status, err.code.toLowerCase(), err.message);
    logger.error('[delegations/verify] error:', err);
    return EP_ERRORS.INTERNAL();
  }
}
