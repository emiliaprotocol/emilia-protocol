// SPDX-License-Identifier: Apache-2.0
// Make a link that lets one named company ask about one person or agent.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { epProblem } from '@/lib/errors';
import { getPublicBaseUrl } from '@/lib/env';
import { newStandingHandle } from '@/lib/authority/standing';
import { normalizeDomain } from '@/lib/standing/domain';
import { call, companyPost, json, uuid } from '@/lib/standing/service';

const DAYS_14_MS = 14 * 24 * 60 * 60 * 1000;

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    const askerDomain = normalizeDomain(body.asker_domain);
    if (!askerDomain) return epProblem(400, 'invalid_domain', "Enter the other company's web domain.");
    const { handle: token, handleHash: tokenHash } = newStandingHandle();
    const expiresAt = new Date(Date.now() + DAYS_14_MS).toISOString();
    const linkId = await call<string>('create_company_link', {
      p_organization_id: company, p_authority_id: uuid(body.authority_id), p_asker_domain: askerDomain,
      p_token_hash: tokenHash, p_expires_at: expiresAt,
    });
    // After the #, so it is not sent to any server when the page is opened.
    return json({ link_id: linkId, url: `${getPublicBaseUrl()}/company/accept#${token}`, asker_domain: askerDomain, expires_at: expiresAt }, 201);
  });
}
