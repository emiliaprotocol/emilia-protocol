// SPDX-License-Identifier: Apache-2.0
// EP Rx Reliance API — evaluate a pharmacy reliance packet.
//
// POST /api/v1/rx-reliance/evaluate
//   body: { challenge, packet, opts?, now?, appeal_bundle? }
//   -> { verdict, rely, determination, reasons, checks, appeal_bundle? }
//
// The hosted, concierge-grade surface over EP-NCPDP-RX-RELIANCE-PROFILE-v1
// (lib/ncpdp/rx-reliance.js). A relying party (payer / PBM / pharmacy / hub /
// auditor) posts its own pinned EP-RX-EVIDENCE-CHALLENGE-v1 and an
// EP-RX-RELIANCE-PACKET-v1 and gets back ONE closed rx verdict. Pure and
// fail-closed: the reliance kernel introduces no new crypto and this route adds
// no transaction state. NO PHI: consent and clinical legs are signed keyed
// commitments, never records; optional appeal export requires a deployment-held
// privacy key and emits a projected bundle rather than copying the request.
// The relying party supplies its own pinned keys in `opts` (approverKeys,
// logPublicKey, rpId, revokerKeys); EMILIA is never in the trust path.
import { NextRequest, NextResponse } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { EP_ERRORS, epProblem } from '@/lib/errors';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '@/lib/logger.js';
import { getRxPrivacyConfig } from '@/lib/env.js';
import { evaluateRxReliance, buildRxAppealBundle, RX_VERDICTS } from '@/lib/ncpdp/rx-reliance.js';

const MAX_BODY_BYTES = 256 * 1024;

export async function POST(request: NextRequest): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return EP_ERRORS.UNAUTHORIZED();

    const parsed = await readEpJson(request, MAX_BODY_BYTES, undefined);
    if (!parsed.ok) return (parsed as { ok: false; response: NextResponse }).response;
    const body: any = parsed.value || {};

    if (!body.challenge || typeof body.challenge !== 'object') return EP_ERRORS.BAD_REQUEST('challenge (EP-RX-EVIDENCE-CHALLENGE-v1) is required');
    if (!body.packet || typeof body.packet !== 'object') return EP_ERRORS.BAD_REQUEST('packet (EP-RX-RELIANCE-PACKET-v1) is required');
    const opts = (body.opts && typeof body.opts === 'object') ? body.opts : {};

    const result = evaluateRxReliance({ challenge: body.challenge, packet: body.packet, now: body.now }, opts);
    // Defensive: the kernel only ever returns a member of the closed set; if that
    // contract were ever violated, refuse rather than pass an unknown verdict.
    if (!RX_VERDICTS.includes(result.verdict)) return epProblem(500, 'invalid_verdict', 'reliance kernel returned an unrecognized verdict');

    const response: {
      verdict: typeof result.verdict;
      rely: typeof result.rely;
      determination: typeof result.determination;
      reasons: typeof result.reasons;
      checks: typeof result.checks;
      appeal_bundle?: ReturnType<typeof buildRxAppealBundle>;
    } = {
      verdict: result.verdict,
      rely: result.rely,
      determination: result.determination,
      reasons: result.reasons,
      checks: result.checks,
    };
    if (body.appeal_bundle === true) {
      const privacy = getRxPrivacyConfig();
      if (!privacy) {
        return epProblem(503, 'rx_privacy_key_unavailable', 'privacy-safe appeal bundle export is unavailable');
      }
      response.appeal_bundle = buildRxAppealBundle({
        challenge: body.challenge,
        packet: body.packet,
        result,
        now: body.now ?? Date.now(),
        privacyKey: privacy.key,
        privacyKeyId: privacy.keyId,
      });
    }
    return NextResponse.json(response);
  } catch (err: any) {
    logger.error('rx-reliance evaluate error:', err?.message);
    return EP_ERRORS.INTERNAL();
  }
}
