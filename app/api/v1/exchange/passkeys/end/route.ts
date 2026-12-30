// SPDX-License-Identifier: Apache-2.0
// End a passkey of somebody at your company, for example because it is lost.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { endPasskey } from '@/lib/exchange/passkeys';
import { companyPost } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => endPasskey(company, body.credential_id));
}
