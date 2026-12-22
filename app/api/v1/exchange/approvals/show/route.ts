// SPDX-License-Identifier: Apache-2.0
// What the approval page shows. Its address is known only to the agent that
// asked and whoever that agent sent it to.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { readEpJson } from '@/lib/http/route-body';
import { question } from '@/lib/exchange/passkeys';
import { publishedTerms } from '@/lib/exchange/service';
import { answer, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => question(uuid(parsed.value?.approval_id),
    async (receiver, action) => (await publishedTerms(receiver)).find((t) => t.action_type === action)?.fields ?? null));
}
