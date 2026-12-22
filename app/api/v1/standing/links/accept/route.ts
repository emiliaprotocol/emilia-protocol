// SPDX-License-Identifier: Apache-2.0
// The asking company accepts a link and receives everything it must pin to ask
// later: the handle, the address, the issuer, the key and who to expect.
export const runtime = 'nodejs';

import crypto from 'node:crypto';
import type { NextRequest } from 'next/server';
import { epProblem } from '@/lib/errors';
import { newStandingHandle, standingHandleHash } from '@/lib/authority/standing';
import { domainShows, normalizeDomain, proofRecordValue } from '@/lib/standing/domain';
import { call, companyAccount, companyPost, json, Refusal, standingAddress, standingSigner } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    if (typeof body.link !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(body.link)) throw new Refusal('link_not_found');
    const expected = normalizeDomain(body.supplier_domain);
    if (!expected) return epProblem(400, 'invalid_domain', "Enter your supplier's web domain from your own records.");
    const signer = await standingSigner();
    if (!signer) return epProblem(503, 'temporarily_unavailable', 'This service is not switched on yet.');

    // The link is addressed to whoever holds this company's domain today.
    const own = await companyAccount(company);
    if (!await domainShows(own.domain, proofRecordValue(own.proof_hash))) {
      return epProblem(409, 'own_record_missing', `We can no longer see the DNS record that proves ${own.domain} is yours. Put it back, then try again.`);
    }

    const { handle, handleHash } = newStandingHandle();
    const subject = `person_${crypto.randomBytes(12).toString('base64url')}`; // Different for every asking company.
    const { link_id: linkId, action_type: actionType, company: supplier, person, agent } = await call('accept_company_link', {
      p_token_hash: standingHandleHash(body.link), p_audience: company, p_expected_domain: expected, p_handle_hash: handleHash, p_subject: subject,
    });
    const { issuer, endpoint, jwksUri } = standingAddress();
    return json({
      link_id: linkId, supplier, person, agent,
      ask: {
        // For filing it under the right supplier.
        supplier: supplier.domain, person: person.email,
        endpoint, issuer, jwks_uri: jwksUri, key: signer.publicJwk, alg: signer.alg, client_id: company, handle,
        expected: { company: supplier.domain, subject, actor: agent, action_type: actionType },
      },
    }, 201);
  });
}
