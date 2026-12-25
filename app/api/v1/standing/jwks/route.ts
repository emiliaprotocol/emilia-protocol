// SPDX-License-Identifier: Apache-2.0
// The public key that signs standing answers.
export const runtime = 'nodejs';

import { epProblem } from '@/lib/errors';
import { answer, standingSigner } from '@/lib/standing/service';

export async function GET(): Promise<Response> {
  return answer(async () => {
    const signer = await standingSigner();
    if (!signer) return epProblem(503, 'temporarily_unavailable', 'This service is not switched on yet.');
    return Response.json({ keys: [signer.publicJwk] }, { headers: { 'cache-control': 'public, max-age=300' } });
  });
}
