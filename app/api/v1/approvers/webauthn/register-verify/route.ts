// SPDX-License-Identifier: Apache-2.0
// EP Class A signoff — POST /api/v1/approvers/webauthn/register-verify
//
// Complete passkey enrollment: verify the attestation against the pending
// challenge, convert the COSE key to SPKI (what the offline verifier uses),
// and store the credential with the second-party attestation recorded.

import { NextResponse, NextRequest } from 'next/server';
import { verifyRegistrationResponse } from '@simplewebauthn/server';
import { assertSameOriginWebAuthnResponse } from '@/lib/webauthn-client-data.js';
import { authenticateRequest } from '@/lib/supabase';
import { authEntityId } from '@/lib/auth-projections.js';
import { resolveAuthorizedOrg } from '@/lib/tenant-binding';
import { getGuardedClient } from '@/lib/write-guard';
import { EP_ERRORS, epProblem } from '@/lib/errors';
import { logger } from '@/lib/logger.js';
import { getRpConfig, coseToSpkiP256, APPROVER_ID_PATTERN } from '@/lib/webauthn';
import { readLimitedJson } from '@/lib/http/body-limit';
import { hasApproverEnrollmentPermission } from '@/lib/approver-enrollment-auth.js';
import { vouchForPasskey, VOUCHED_EVENT } from '@/lib/approver-passkeys.js';
import { resolveEnrollmentBasis } from '@/lib/scim/directory-anchor.js';

const MAX_WEBAUTHN_REGISTER_VERIFY_BYTES = 256 * 1024;

/**
 * Local merge of lib/scim/directory-anchor.js's EnrollmentBasisOk |
 * EnrollmentBasisError — that union has no shared discriminant, so a plain
 * `if (x.error)` check can't narrow it. All fields optional here to mirror
 * the two disjoint shapes without changing the runtime check below.
 */
type EnrollmentBasisResult = {
  error?: { status: number; code: string; detail: string };
  basis?: 'directory' | 'operator_attested';
  directoryUserId?: string | null;
  storedApproverId?: string;
  hasDirectory?: boolean;
};

export async function POST(request: NextRequest): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return epProblem(401, 'unauthorized', auth.error);

    // readLimitedJson's inferred parameter/return types don't yet reflect its
    // documented contract (JSDoc @returns above its definition in
    // lib/http/body-limit.ts) — cast at this call site rather than fight the
    // inference the compiler currently derives from the untyped destructure.
    const parsed = await readLimitedJson(
      request,
      MAX_WEBAUTHN_REGISTER_VERIFY_BYTES,
      { invalidValue: {} } as any,
    ) as { ok: true; value: any } | { ok: false; status: number; code: string; detail: string };
    if (!parsed.ok) return epProblem(parsed.status, parsed.code, parsed.detail);
    const body = parsed.value;
    if (!body.approver_id) return epProblem(400, 'missing_approver_id', 'approver_id is required');
    if (!APPROVER_ID_PATTERN.test(body.approver_id)) {
      return epProblem(400, 'invalid_approver_id', 'approver_id must be 3-128 chars of [A-Za-z0-9:_.@-]');
    }
    if (!body.attestation) return epProblem(400, 'missing_attestation', 'attestation (registration response) is required');

    const orgResolution = resolveAuthorizedOrg(auth, body.organization_id, { requireBound: true }) as {
      error?: { status: number; code: string; detail: string };
      organizationId?: string;
      unbound?: boolean;
    };
    if (orgResolution.error) {
      return epProblem(orgResolution.error.status, orgResolution.error.code, orgResolution.error.detail);
    }
    // resolveAuthorizedOrg's return type is a non-discriminated union (all
    // fields optional), so the `if (orgResolution.error) return` above does
    // not narrow this for the type checker even though the contract
    // guarantees organizationId is set whenever error isn't.
    const organizationId = orgResolution.organizationId as string;
    if (!hasApproverEnrollmentPermission(auth)) {
      return epProblem(403, 'insufficient_permissions', 'Approver enrollment requires approver.enroll or admin permission');
    }

    const supabase = getGuardedClient();

    // Directory anchor (authoritative): resolve the basis on which this operator
    // may bind approver_id under this org. A directory org rejects an approver
    // not in its provisioned directory; a non-directory org records the
    // operator-attested basis. This must precede the credential INSERT below.
    const basisResolution = await resolveEnrollmentBasis(supabase, organizationId, body.approver_id) as EnrollmentBasisResult;
    if (basisResolution.error) {
      return epProblem(basisResolution.error.status, basisResolution.error.code, basisResolution.error.detail);
    }
    // The canonical approver_id to key the credential and its challenge under:
    // NORMALIZED in directory mode (so deprovision/signoff can find it), RAW in
    // operator_attested mode. register-options stored the challenge under the
    // same value.
    const storedApproverId = basisResolution.storedApproverId;

    // Latest unconsumed, unexpired registration challenge for this approver.
    const { data: challenges, error: chErr } = await supabase
      .from('webauthn_challenges')
      .select('id, challenge, expires_at')
      .eq('kind', 'registration')
      .eq('organization_id', organizationId)
      .eq('approver_id', storedApproverId)
      .is('consumed_at', null)
      .order('created_at', { ascending: false })
      .limit(1);
    if (chErr) {
      logger.error('[webauthn] register-verify: challenge load failed:', chErr);
      return epProblem(500, 'internal_error', 'Failed to load registration challenge');
    }
    const challengeRow = (challenges || [])[0];
    if (!challengeRow) return epProblem(404, 'no_pending_challenge', 'No pending registration challenge — call register-options first');
    if (new Date(challengeRow.expires_at) < new Date()) {
      return epProblem(410, 'challenge_expired', 'Registration challenge expired — call register-options again');
    }

    const { rpID, origin } = getRpConfig();
    let verification;
    try {
      assertSameOriginWebAuthnResponse(body.attestation);
      verification = await verifyRegistrationResponse({
        response: body.attestation,
        expectedChallenge: challengeRow.challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: true,
        // Same ES256-only list register-options offered. Pinned rather than
        // left to the library default, which @simplewebauthn v14 narrowed and
        // made runtime-dependent (ML-DSA-44 first where WebCrypto supports it).
        supportedAlgorithmIDs: [-7],
      });
    } catch (e) {
      return epProblem(400, 'attestation_invalid', `Attestation verification failed: ${e.message}`);
    }
    if (!verification.verified || !verification.registrationInfo) {
      return epProblem(400, 'attestation_invalid', 'Attestation did not verify');
    }

    const { credential, fmt } = verification.registrationInfo;

    // COSE → P-256 SPKI DER. Rejects anything that isn't EC2/ES256/P-256, so
    // every stored credential is verifiable offline with node:crypto alone.
    let spki;
    try {
      spki = coseToSpkiP256(credential.publicKey);
    } catch (e) {
      return epProblem(400, 'unsupported_key', `Credential key not ES256/P-256: ${e.message}`);
    }

    // The enrollment key speaks for the organization. What speaks for this person,
    // or for another approver who knows them, is a passkey: see lib/approver-passkeys.ts.
    const standing = await vouchForPasskey(supabase, {
      organizationId,
      approverId: storedApproverId as string,
      enrollmentChallenge: challengeRow.challenge,
      credentialId: credential.id,
      publicKey: credential.publicKey,
    }, { confirmation: body.confirmation, wait: body.wait });
    if ('refusal' in standing) {
      const { status, code, detail, confirm } = standing.refusal;
      return epProblem(status, code, detail, confirm ? { confirm } : undefined);
    }
    const { vouched } = standing;

    // Written down before the passkey is stored, so that there is never one without it.
    const { error: noteErr } = await supabase.from('audit_events').insert({
      event_type: VOUCHED_EVENT,
      actor_id: authEntityId(auth as any),
      actor_type: 'principal',
      target_type: 'approver_credential',
      target_id: credential.id,
      action: 'vouched',
      before_state: null,
      after_state: { organization_id: organizationId, approver_id: storedApproverId, challenge_id: challengeRow.id, ...vouched },
    });
    if (noteErr) {
      logger.error('[webauthn] register-verify: note insert failed:', noteErr);
      return epProblem(500, 'internal_error', 'Failed to record what stands behind this passkey');
    }

    // Challenge consumption and credential insertion must be one database
    // transaction. The preflight read above is only for the WebAuthn ceremony;
    // the RPC locks the challenge again and refuses a concurrent/replayed
    // registration before inserting the credential.
    const { data: registration, error: registrationErr } = await supabase.rpc(
      'complete_webauthn_registration_atomic',
      {
        p_challenge_id: challengeRow.id,
        p_organization_id: organizationId,
        p_approver_id: storedApproverId,
        p_credential: {
          credential_id: credential.id,
          public_key_cose: Buffer.from(credential.publicKey).toString('base64url'),
          public_key_spki: spki.toString('base64url'),
          // One that has to wait is stored as good for nothing. It gets its class and
          // its start below, in one step, so it can never count too early.
          key_class: vouched.counts_from ? 'C' : 'A',
          sign_count: credential.counter ?? 0,
          transports: credential.transports || null,
          attestation_fmt: fmt || null,
          approver_name: typeof body.approver_name === 'string' ? body.approver_name.slice(0, 200) : null,
          // Second-party attestation: the authenticated entity that confirmed
          // enrollment, never the approver's own assertion.
          attested_by: authEntityId(auth as any),
          // How the operator was authorized to bind this approver_id: matched an
          // active directory user ('directory'), or operator-vouched with no
          // provisioned directory ('operator_attested').
          enrollment_basis: basisResolution.basis,
          directory_user_id: basisResolution.directoryUserId || null,
        },
      },
    );
    if (registrationErr || registration?.error) {
      const code = registration?.error;
      if (code === 'credential_exists' || registrationErr?.code === '23505') {
        return epProblem(409, 'credential_exists', 'This credential is already enrolled');
      }
      if (code === 'challenge_consumed') {
        return epProblem(409, 'challenge_replayed', 'Registration challenge was already consumed');
      }
      if (code === 'challenge_expired') {
        return epProblem(410, 'challenge_expired', 'Registration challenge expired — call register-options again');
      }
      logger.error('[webauthn] register-verify: atomic enrollment failed:', registrationErr || registration);
      return epProblem(500, 'internal_error', 'Failed to store credential');
    }
    // Two enrollments at the same moment: the database lets only one be the first.
    let countsFrom = vouched.counts_from;
    if (!countsFrom && Date.parse(registration?.valid_from) > Date.now()) countsFrom = new Date(registration.valid_from).toISOString();
    if (vouched.counts_from) {
      const { data: started, error: startErr } = await supabase
        .from('approver_credentials')
        .update({ key_class: 'A', valid_from: vouched.counts_from })
        .eq('organization_id', organizationId)
        .eq('credential_id', credential.id)
        .select('credential_id');
      if (startErr || started?.length !== 1) {
        logger.error('[webauthn] register-verify: start of a waiting credential failed:', startErr);
        return epProblem(500, 'internal_error', 'The passkey was stored but will not count. Enroll it again.');
      }
    }

    return NextResponse.json({
      enrolled: true,
      organization_id: organizationId,
      // The canonical id the credential was stored under (normalized in
      // directory mode) — the value a caller must use at signoff time.
      approver_id: storedApproverId,
      credential_id: registration?.credential_id || credential.id,
      key_class: 'A',
      // What a relying party pins under credential_id (`approverKeys` of the packages) to
      // check this person's signature in an approval without asking us.
      public_key: spki.toString('base64url'),
      attested_by: authEntityId(auth as any),
      enrollment_basis: registration?.enrollment_basis || basisResolution.basis,
      // What stood behind this passkey, and from when it counts. Null: it counts now.
      vouched_by: vouched.by,
      counts_from: countsFrom,
    }, { status: 201 });
  } catch (err) {
    logger.error('[webauthn] POST register-verify error:', err);
    return epProblem(500, 'internal_error', 'Registration verification failed');
  }
}
