// SPDX-License-Identifier: Apache-2.0
// The signed record of one job. Either company can have it.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { record } from '@/lib/exchange/service';
import { companyPost, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.ask', async (company, body) => record(company, uuid(body.clearing_id)));
}
