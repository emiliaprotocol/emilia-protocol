// SPDX-License-Identifier: Apache-2.0
// The buying company takes back an order that nobody has accepted yet.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { call, companyPost, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    await call('close_exchange_order', { p_order_id: uuid(body.order_id), p_state: 'withdrawn', p_organization_id: company });
    return { state: 'withdrawn' };
  });
}
