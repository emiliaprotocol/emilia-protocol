// SPDX-License-Identifier: Apache-2.0
// A one-time link with which a person you have named sets up their passkey.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { getPublicBaseUrl } from '@/lib/env';
import { linkNeeds, random, secretHash } from '@/lib/exchange/passkeys';
import { call, companyPost, json, Refusal } from '@/lib/standing/service';

const THREE_DAYS_MS = 3 * 24 * 60 * 60 * 1000;

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    if (typeof body.email !== 'string') throw new Refusal('invalid_request');
    const secret = random();
    const expires = new Date(Date.now() + THREE_DAYS_MS).toISOString();
    await call('invite_company_passkey', { p_organization_id: company, p_subject_ref: body.email.trim().toLowerCase(), p_token_hash: secretHash(secret), p_challenge: random(), p_expires_at: expires });
    return json({ url: `${getPublicBaseUrl()}/company/passkey#${secret}`, expires_at: expires, confirm: await linkNeeds(secret) }, 201);
  });
}
