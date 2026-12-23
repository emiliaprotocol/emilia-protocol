// SPDX-License-Identifier: Apache-2.0
// What a company says, in its own DNS, about orders in its name. For anyone.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { epProblem } from '@/lib/errors';
import { normalizeDomain, orderRule } from '@/lib/standing/domain';
import { answer } from '@/lib/standing/service';

export async function GET(request: NextRequest): Promise<Response> {
  const company = normalizeDomain(new URL(request.url).searchParams.get('company'));
  if (!company) return epProblem(400, 'invalid_domain', 'Type the web address of the company, for example acme.com.');
  return answer(async () => ({ company, confirmed_only: await orderRule(company) }));
}
