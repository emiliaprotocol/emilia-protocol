import { NextResponse, NextRequest } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { EP_ERRORS } from '@/lib/errors';
import { authEntityId } from '@/lib/auth-projections.js';
import { verifyHandshake } from '@/lib/handshake';
import { EP_ERROR_CODES } from '@/lib/errors/taxonomy';
import { epError, epHandshakeRefusal } from '@/lib/errors/response';
import { authorizeHandshakeVerify } from '@/lib/handshake-auth';
import { getGuardedClient } from '@/lib/write-guard';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '../../../../../lib/logger.js';

const MAX_BODY_BYTES = 256 * 1024;

// lib/handshake/verify.js documents this shape via a JSDoc @typedef, not a
// real exported TS type, so it is redeclared here rather than imported.
type VerifyHandshakeResult = {
  handshake_id: string;
  outcome: 'accepted' | 'rejected' | 'partial' | 'expired';
  reason_codes: string[];
  assurance_achieved?: string | null;
  policy_version?: string;
  consumed_at?: string | null;
  expires_at?: string | null;
  server_now?: string | null;
  error?: string;
};

/**
 * POST /api/handshake/[handshakeId]/verify
 *
 * Evaluate a handshake — check all presentations against the policy
 * and return a result (accepted, rejected, or partial).
 *
 * A handshake is accepted once. Every later check is answered with 200, rejected
 * and binding_already_consumed, also after the handshake was revoked. One that
 * was rejected, expired or revoked without being accepted is answered with 409.
 */
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ handshakeId: string }> }
): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return epError(EP_ERROR_CODES.UNAUTHORIZED);

    const { handshakeId } = await params;

    // ── Authorization: caller must be a party or have verify permission ──
    const actorId = authEntityId(auth);
    const supabase = getGuardedClient();
    await authorizeHandshakeVerify(supabase, actorId, handshakeId);

    const parsed = await readEpJson(request, MAX_BODY_BYTES, { invalidValue: {} });
    if (!parsed.ok) return parsed.response;
    const body = parsed.value ?? {};

    const result = (await verifyHandshake(handshakeId, {
      actor: actorId,
      payload: body.payload || null,
      nonce: body.nonce || null,
      action_hash: body.action_hash || null,
      policy_hash: body.policy_hash || null,
    })) as VerifyHandshakeResult;

    if (result.error) {
      // Same info-leak posture as the present route: the verifier/DB error can
      // carry internal detail. Log server-side; return a generic code with no
      // client-facing detail. (LOW audit finding.)
      logger.error('[handshake:verify] Verification failed:', result.error);
      return epError(EP_ERROR_CODES.HANDSHAKE_VERIFICATION_FAILED);
    }

    return NextResponse.json(result);
  } catch (err) {
    const refusal = epHandshakeRefusal(err);
    if (refusal) return refusal;
    logger.error('Handshake verification error:', err);
    return epError(EP_ERROR_CODES.INTERNAL);
  }
}
