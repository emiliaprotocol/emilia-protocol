// SPDX-License-Identifier: Apache-2.0
// Discovery document for one directory connection, so that Microsoft Entra ID
// can accept its statements as a federated credential. Nobody signs in here.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { getPublicBaseUrl } from '@/lib/env';
import { connectionAddress } from '@/lib/standing/directory';
import { answer, uuid } from '@/lib/standing/service';

export async function GET(_request: NextRequest, { params }: { params: Promise<{ id: string }> }): Promise<Response> {
  return answer(async () => {
    const { issuer, jwksUri } = connectionAddress(getPublicBaseUrl(), uuid((await params).id));
    return Response.json({
      issuer, jwks_uri: jwksUri, response_types_supported: ['id_token'], subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
    }, { headers: { 'cache-control': 'public, max-age=300' } });
  });
}
