// SPDX-License-Identifier: Apache-2.0
// The one question a company asks before it does what another company's agent
// asked for. See lib/exchange/service.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { checkRateLimit } from '@/lib/rate-limit';
import { clear } from '@/lib/exchange/service';
import { companyPost, Refusal } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.ask', async (company, body) => {
    if (!(await checkRateLimit(company, 'standing_ask')).allowed) throw new Refusal('too_many_requests');
    return clear(company, body);
  });
}
