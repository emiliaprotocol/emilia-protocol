// SPDX-License-Identifier: Apache-2.0
// Make a new key of one kind. The previous key of that kind stops working.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { generateApiKey } from '@/lib/supabase';
import { call, companyPost, json, Refusal } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, { kind }) => {
    if (kind !== 'company' && kind !== 'payment_system') throw new Refusal('invalid_request');
    const { key, hash, prefix } = generateApiKey();
    await call('replace_company_key', { p_organization_id: company, p_kind: kind, p_key_hash: hash, p_key_prefix: prefix });
    return json({ kind, api_key: key }, 201);
  });
}
