// SPDX-License-Identifier: Apache-2.0
// Free a job number the other company never gave an answer for.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { isJob } from '@/lib/exchange/instruction';
import { agentAction, lostDomain, ownDomain } from '@/lib/exchange/service';
import { call, companyPost, Refusal } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    if (!isJob(body.job)) throw new Refusal('invalid_request');
    const own = await ownDomain(company);
    if (!own.proved) return lostDomain(own.domain);
    await call('release_exchange_job', { p_organization_id: company, p_action_type: agentAction(body.action), p_job: body.job });
    return { released: true };
  });
}
