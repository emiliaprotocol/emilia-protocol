// SPDX-License-Identifier: Apache-2.0
// The receiving company says what happened to a job it had cleared.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { record } from '@/lib/exchange/service';
import { call, companyPost, Refusal, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.ask', async (company, body) => {
    const id = uuid(body.clearing_id);
    if (typeof body.outcome !== 'string' || (body.reference !== undefined && typeof body.reference !== 'string')) throw new Refusal('invalid_request');
    await call('report_exchange_job', { p_receiver_id: company, p_clearing_id: id, p_state: body.outcome, p_reference: body.reference ?? null });
    return record(company, id);
  });
}
