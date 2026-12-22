// SPDX-License-Identifier: Apache-2.0
// Let an AI agent act for a person who already can. It ends when theirs does.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { call, companyPost, json, Refusal, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    if (typeof body.agent !== 'string') throw new Refusal('invalid_request');
    const authorityId = await call<string>('grant_company_agent', {
      p_organization_id: company, p_person_authority_id: uuid(body.person_authority_id), p_agent: body.agent.trim(),
    });
    return json({ authority_id: authorityId, agent: body.agent.trim() }, 201);
  });
}
