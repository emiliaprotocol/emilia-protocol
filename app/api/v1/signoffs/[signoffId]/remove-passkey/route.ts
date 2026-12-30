// SPDX-License-Identifier: Apache-2.0
// POST /api/v1/signoffs/[signoffId]/remove-passkey
//
// A passkey that was enrolled for an approver without a confirmation does not
// count for 72 hours, and the approver sees it on every signing page until then
// (lib/approver-passkeys.ts). This takes such a passkey away. Like signing, it
// needs no API key: the link says which approver, and a passkey of the
// organization signs for exactly this removal. A passkey that counts already is
// never taken away here.

import { NextRequest, NextResponse } from 'next/server';
import { getGuardedClient } from '@/lib/write-guard';
import { epProblem } from '@/lib/errors';
import { logger } from '@/lib/logger.js';
import { APPROVER_ID_PATTERN, SIGNOFF_ID_PATTERN } from '@/lib/webauthn';
import { loadSignoffForSigning } from '@/lib/webauthn-signoff';
import { removeWaitingPasskey } from '@/lib/approver-passkeys.js';
import { normalizeUserName } from '@/lib/scim/core.js';
import { readLimitedJson } from '@/lib/http/body-limit';

const MAX_REMOVE_PASSKEY_BYTES = 64 * 1024;

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ signoffId: string }> },
): Promise<NextResponse> {
  try {
    const { signoffId } = await params;
    if (!SIGNOFF_ID_PATTERN.test(signoffId || '')) {
      return epProblem(400, 'invalid_signoff_id', 'signoff_id must match sig_<32-hex>');
    }
    const parsed = await readLimitedJson(request, MAX_REMOVE_PASSKEY_BYTES, { invalidValue: {} } as any);
    if (!parsed.ok) {
      const failure = parsed as { ok: false; status: number; code: string; detail: string };
      return epProblem(failure.status, failure.code, failure.detail);
    }
    const body = (parsed as { ok: true; value: any }).value;
    if (!body.approver_id || !APPROVER_ID_PATTERN.test(body.approver_id)) {
      return epProblem(400, 'invalid_approver_id', 'approver_id is required (3-128 chars of [A-Za-z0-9:_.@-])');
    }

    const supabase = getGuardedClient();
    // The signoff may be decided or over. It only says which approver of which organization.
    const loaded = await loadSignoffForSigning(supabase, signoffId);
    if (loaded.error) return loaded.error;
    if (!loaded.organizationId) {
      return epProblem(409, 'receipt_not_org_bound', 'This signoff belongs to no organization');
    }
    const expectedApproverId = loaded.requestEvent.after_state.approver_id
      || loaded.requestEvent.after_state.quorum?.approver_id
      || null;
    if (!expectedApproverId || body.approver_id !== expectedApproverId) {
      return epProblem(403, 'approver_mismatch', 'Approver does not match the signoff request');
    }

    const result = await removeWaitingPasskey(supabase, {
      organizationId: loaded.organizationId,
      approverIds: [...new Set([body.approver_id, normalizeUserName(body.approver_id)])],
      credentialId: body.credential_id,
      assertion: body.assertion,
    });
    if ('refusal' in result) {
      const { status, code, detail } = result.refusal;
      return epProblem(status, code, detail);
    }
    return NextResponse.json({ removed: true, ...result.removed });
  } catch (err) {
    logger.error('[webauthn] POST remove-passkey error:', err);
    return epProblem(500, 'internal_error', 'Could not take the passkey away');
  }
}
