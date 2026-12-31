// SPDX-License-Identifier: Apache-2.0
// EP Class A signoff — GET /api/v1/approvers/webauthn/credentials?approver_id=...
//
// The active passkeys of one approver of the caller's organization, each with its public
// key. A relying party pins them once (`approverKeys` of the packages) and then checks the
// person's own signature in an approval without asking us. These are the credentials that
// the signing route accepts. Whoever may enroll an approver may read them.

import { NextResponse, NextRequest } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { resolveAuthorizedOrg } from '@/lib/tenant-binding';
import { getGuardedClient } from '@/lib/write-guard';
import { epProblem } from '@/lib/errors';
import { logger } from '@/lib/logger.js';
import { APPROVER_ID_PATTERN } from '@/lib/webauthn';
import { loadApproverCredentials } from '@/lib/webauthn-signoff';
import { hasApproverEnrollmentPermission } from '@/lib/approver-enrollment-auth.js';

export async function GET(request: NextRequest): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    // While nobody can look the key up, nobody knows whether it is valid.
    if (auth.status === 503) return epProblem(503, 'auth_service_unavailable', 'Authentication service unavailable');
    if (auth.error) return epProblem(401, 'unauthorized', auth.error);

    const { error, organizationId } = resolveAuthorizedOrg(auth, undefined, { requireBound: true });
    if (error || !organizationId) {
      return epProblem(error?.status ?? 403, error?.code ?? 'entity_not_org_bound', error?.detail ?? 'No organization');
    }
    if (!hasApproverEnrollmentPermission(auth)) {
      return epProblem(403, 'insufficient_permissions', 'Reading enrolled passkeys requires approver.enroll or admin permission');
    }

    const approverId = new URL(request.url).searchParams.get('approver_id');
    if (!approverId) return epProblem(400, 'missing_approver_id', 'approver_id is required');
    if (!APPROVER_ID_PATTERN.test(approverId)) {
      return epProblem(400, 'invalid_approver_id', 'approver_id must be 3-128 chars of [A-Za-z0-9:_.@-]');
    }

    const loaded = await loadApproverCredentials(getGuardedClient(), approverId, organizationId);
    if (loaded.error) return loaded.error;
    return NextResponse.json({
      organization_id: organizationId,
      credentials: loaded.credentials.map((credential) => ({
        approver_id: credential.approver_id,
        credential_id: credential.credential_id,
        key_class: 'A',
        public_key: credential.public_key_spki,
        enrolled_at: credential.valid_from,
      })),
    }, { headers: { 'cache-control': 'no-store' } });
  } catch (err) {
    logger.error('[webauthn] GET credentials error:', err);
    return epProblem(500, 'internal_error', 'Enrolled passkeys could not be read');
  }
}
