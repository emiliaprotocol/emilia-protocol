// SPDX-License-Identifier: Apache-2.0
// "Can this person, or this agent, still act for that company right now?"
// RFC 7662 introspection with a signed RFC 9701 answer. See lib/authority/standing.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { getGuardedClient } from '@/lib/write-guard';
import { checkRateLimit } from '@/lib/rate-limit';
import { epProblem } from '@/lib/errors';
import { handleStandingRequest } from '@/lib/authority/standing';
import { supabaseAuthorityStore } from '@/lib/authority/store';
import { answer, companyFor, hostedDirectory, hostedHandles, Refusal, standingSigner } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const who = await companyFor(request, 'company.ask');
  if ('response' in who) return who.response;
  return answer(async () => {
    if (!(await checkRateLimit(who.company, 'standing_ask')).allowed) throw new Refusal('too_many_requests');
    const signer = await standingSigner();
    if (!signer) return epProblem(503, 'temporarily_unavailable', 'This service is not switched on yet.');
    return handleStandingRequest(request, {
      signer, handles: hostedHandles, directory: hostedDirectory, store: supabaseAuthorityStore(getGuardedClient()),
      authenticate: async () => who.company,
    });
  });
}
