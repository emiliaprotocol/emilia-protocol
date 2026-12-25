// SPDX-License-Identifier: Apache-2.0
// Stop accepting one kind of action from agents.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { agentAction } from '@/lib/exchange/service';
import { call, companyPost } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    await call('end_exchange_terms', { p_organization_id: company, p_action_type: agentAction(body.action) });
    return { ended: true };
  });
}
