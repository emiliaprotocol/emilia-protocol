// SPDX-License-Identifier: Apache-2.0
// End a person's or an agent's authority. Agents acting for the person end too.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { call, companyPost, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    await call('end_company_authority', { p_organization_id: company, p_authority_id: uuid(body.authority_id) });
    return { ended: true };
  });
}
