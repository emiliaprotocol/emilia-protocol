import { NextRequest, NextResponse } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { authEntityActor } from '@/lib/auth-projections.js';
import { consumeSignoff } from '@/lib/signoff/consume';
import { SignoffError } from '@/lib/signoff/errors.js';
import { EP_ERRORS, epProblem } from '@/lib/errors';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '../../../../../lib/logger.js';

const MAX_BODY_BYTES = 64 * 1024;

/**
 * POST /api/signoff/[signoffId]/consume
 *
 * Consume a signoff attestation — marks the attestation as used by
 * binding it to a specific execution. A consumed signoff cannot be
 * reused, ensuring one-time authorization semantics.
 *
 * Required body fields:
 *   - executionRef: Reference to the execution consuming this signoff
 */
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ challengeId: string }> },
): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return EP_ERRORS.UNAUTHORIZED();

    const { challengeId: signoffId } = await params;
    // readEpJson's own return type is presently inferred (its source module
    // has not been given explicit type annotations yet), which loses the
    // `ok`-discriminated union shape its JSDoc has always documented. Pin the
    // real, unchanged contract here so this call site narrows correctly.
    const parsed = (await readEpJson(request, MAX_BODY_BYTES, undefined)) as
      | { ok: false; response: NextResponse; error: any }
      | { ok: true; value: any };
    if (!parsed.ok) return parsed.response;
    const body = parsed.value;

    if (!body.executionRef) {
      return EP_ERRORS.BAD_REQUEST('Missing required field: executionRef');
    }

    const result = await consumeSignoff({
      actor: authEntityActor(auth as any),
      signoffId,
      executionRef: body.executionRef,
    } as any);

    if (result.error) {
      return epProblem(result.status || 500, 'signoff_consumption_failed', result.error);
    }

    return NextResponse.json(result, { status: 201 });
  } catch (err) {
    // A refusal has its own status. A 5xx carries database text and stays opaque.
    if (err instanceof SignoffError && err.status < 500) {
      return epProblem(err.status, err.code.toLowerCase(), err.message);
    }
    logger.error('Signoff consumption error:', err);
    return EP_ERRORS.INTERNAL();
  }
}
