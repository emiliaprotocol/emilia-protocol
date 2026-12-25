// SPDX-License-Identifier: Apache-2.0
// End a link. Either company can. The asking company also uses this to put aside
// a link that the supplier has ended.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { call, companyPost, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    await call('end_company_link', { p_organization_id: company, p_link_id: uuid(body.link_id) });
    return { ended: true };
  });
}
