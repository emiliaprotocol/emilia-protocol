import { NextResponse, NextRequest } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { authEntityId } from '@/lib/auth-projections.js';
import { getGuardedClient } from '@/lib/write-guard';
import { getHandshake } from '@/lib/handshake';
import { EP_ERRORS, epProblem, lookupFailed } from '@/lib/errors';
import { EP_ERROR_CODES } from '@/lib/errors/taxonomy';
import { epError } from '@/lib/errors/response';
import { logger } from '../../../../lib/logger.js';

/**
 * GET /api/handshake/[handshakeId]
 *
 * Get full handshake state including parties, presentations, binding, and result.
 * Access restricted to parties of the handshake.
 */
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ handshakeId: string }> }
): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return epError(EP_ERROR_CODES.UNAUTHORIZED);

    const { handshakeId } = await params;

    // Access control: only parties to the handshake may view it
    const supabase = getGuardedClient();
    const entityId = authEntityId(auth);

    const { data: party, error: partyError } = await supabase
      .from('handshake_parties')
      .select('id')
      .eq('handshake_id', handshakeId)
      .eq('entity_ref', entityId)
      .limit(1) // an entity can have more than one role
      .maybeSingle();

    if (partyError?.code === '22P02') {
      return epError(EP_ERROR_CODES.INVALID_INPUT, 'The handshake ID must be a UUID');
    }
    if (lookupFailed(partyError)) {
      logger.error('Handshake party lookup failed:', partyError);
      return epError(EP_ERROR_CODES.DB_ERROR);
    }
    if (!party) {
      return epError(EP_ERROR_CODES.FORBIDDEN, 'Only parties to the handshake may view it');
    }

    const result: any = await getHandshake(handshakeId, entityId);

    if (result.error) {
      return epError(EP_ERROR_CODES.HANDSHAKE_NOT_FOUND, result.error);
    }

    return NextResponse.json(result);
  } catch (err) {
    logger.error('Handshake detail error:', err);
    const unread = err.name === 'HandshakeError' && err.status === 503;
    return epError(unread ? EP_ERROR_CODES.DB_ERROR : EP_ERROR_CODES.INTERNAL);
  }
}
