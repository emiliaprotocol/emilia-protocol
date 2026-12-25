// SPDX-License-Identifier: Apache-2.0
// What a company says, in its own DNS, about orders in its name, and the keys it signs with. For anyone.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { epProblem } from '@/lib/errors';
import { companySays, normalizeDomain } from '@/lib/standing/domain';
import { answer } from '@/lib/standing/service';

export async function GET(request: NextRequest): Promise<Response> {
  const company = normalizeDomain(new URL(request.url).searchParams.get('company'));
  if (!company) return epProblem(400, 'invalid_domain', 'Type the web address of the company, for example acme.com.');
  return answer(async () => {
    const { rule, keys } = await companySays(company);
    return { company, confirmed_only: rule, keys };
  });
}
