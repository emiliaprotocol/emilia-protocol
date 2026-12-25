// SPDX-License-Identifier: Apache-2.0
// The public key of one directory connection. Okta and Microsoft fetch this.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { getGuardedClient } from '@/lib/write-guard';
import { epProblem } from '@/lib/errors';
import { answer, read, uuid } from '@/lib/standing/service';

export async function GET(_request: NextRequest, { params }: { params: Promise<{ id: string }> }): Promise<Response> {
  return answer(async () => {
    const id = uuid((await params).id);
    const row = await read(getGuardedClient().from('company_directories').select('public_jwk').eq('directory_id', id).maybeSingle());
    if (!row) return epProblem(404, 'not_found', 'No such connection');
    return Response.json({ keys: [row.public_jwk] }, { headers: { 'cache-control': 'public, max-age=300' } });
  });
}
