// SPDX-License-Identifier: Apache-2.0
// What the approval page shows. Whoever has the instruction can find the
// address: the agent, its person and the receiving company. They know the details
// already. Only the person's passkey can answer.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { readEpJson } from '@/lib/http/route-body';
import { question } from '@/lib/exchange/passkeys';
import { answer, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => question(uuid(parsed.value?.approval_id)));
}
