import { NextRequest, NextResponse } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { authEntityDbId, authEntityActor } from '@/lib/auth-projections.js';
import { protocolWrite, COMMAND_TYPES } from '@/lib/protocol-write';
import { EP_ERRORS, protocolWriteProblem } from '@/lib/errors';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '../../../../lib/logger.js';

const MAX_BODY_BYTES = 32 * 1024;

// readEpJson's inferred return type doesn't discriminate cleanly on `ok`
// (lib/http/route-body.js is still untyped) — pin the real contract here and
// cast at the call site rather than fighting the widened inference.
type ReadEpJsonResult =
  | { ok: true; value: any }
  | { ok: false; response: NextResponse; error?: any };

/**
 * POST /api/receipts/confirm
 * 
 * Bilateral attestation confirmation. Routes through canonical writer.
 * The entity that the receipt is ABOUT confirms or disputes the claim.
 */
export async function POST(request: NextRequest): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return EP_ERRORS.UNAUTHORIZED();

    const parsed = (await readEpJson(request, MAX_BODY_BYTES, undefined)) as ReadEpJsonResult;
    if (!parsed.ok) return parsed.response;
    const body = parsed.value;
    if (!body.receipt_id || body.confirm === undefined) {
      return EP_ERRORS.BAD_REQUEST('receipt_id and confirm (boolean) are required');
    }

    const result = await protocolWrite({
      type: COMMAND_TYPES.CONFIRM_RECEIPT,
      input: {
        receipt_id: body.receipt_id,
        confirming_entity_id: authEntityDbId(auth),
        confirm: body.confirm,
      },
      actor: authEntityActor(auth),
    });

    if (result.error) {
      return NextResponse.json({ error: result.error }, { status: result.status || 500 });
    }

    const message = body.confirm
      ? 'Both parties confirmed. Receipt upgraded to bilateral provenance (0.8x weight).'
      : 'Counterparty disputed the receipt. Provenance remains self_attested (0.3x weight).';

    return NextResponse.json({ ...result, _message: message });
  } catch (err) {
    logger.error('Bilateral confirmation error:', err);
    return protocolWriteProblem(err, 'Receipt confirmation');
  }
}
