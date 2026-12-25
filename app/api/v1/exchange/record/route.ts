// SPDX-License-Identifier: Apache-2.0
// The signed record of one job. Either company can have it. The sending company
// can also ask by its own order number, before it pays an invoice for it.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { isJob } from '@/lib/exchange/instruction';
import { orderRecord, record } from '@/lib/exchange/service';
import { companyPost, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.ask', async (company, body) => (isJob(body.order) ? orderRecord(company, body.order) : record(company, uuid(body.clearing_id))));
}
