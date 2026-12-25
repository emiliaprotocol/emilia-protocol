// SPDX-License-Identifier: Apache-2.0
// Start a read-only connection to the company's own directory. Returns what its
// administrator enters in Okta or Microsoft Entra ID, and the DNS record that
// names this directory as the company's.
export const runtime = 'nodejs';

import crypto from 'node:crypto';
import type { NextRequest } from 'next/server';
import { seal } from '@/lib/crypto/secret-box';
import { getPublicBaseUrl } from '@/lib/env';
import { epProblem } from '@/lib/errors';
import { directoryRecord } from '@/lib/standing/domain';
import { connectionAddress, newConnectionKey, normalizeHost } from '@/lib/standing/directory';
import { call, companyAccount, companyPost, json, Refusal } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, { provider, host: given }) => {
    if (provider !== 'okta' && provider !== 'entra') throw new Refusal('invalid_request');
    const host = normalizeHost(provider, given);
    if (!host) {
      return epProblem(400, 'invalid_host', provider === 'okta'
        ? 'Enter your Okta address, for example acme.okta.com.' : 'Enter your directory (tenant) ID from Microsoft Entra.');
    }
    const { domain } = await companyAccount(company);
    const directoryId = crypto.randomUUID();
    const { signingKey, publicJwk } = await newConnectionKey();
    await call('add_company_directory', {
      p_organization_id: company, p_directory_id: directoryId, p_provider: provider, p_host: host,
      p_signing_key: seal(signingKey), p_public_jwk: publicJwk,
    });
    return json({
      directory_id: directoryId, provider, host, address: connectionAddress(getPublicBaseUrl(), directoryId),
      record: directoryRecord(domain, provider, host),
    }, 201);
  });
}
