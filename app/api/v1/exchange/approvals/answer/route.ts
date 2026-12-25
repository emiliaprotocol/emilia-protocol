// SPDX-License-Identifier: Apache-2.0
// The person's yes or no, signed with their passkey.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { readEpJson } from '@/lib/http/route-body';
import { decide } from '@/lib/exchange/passkeys';
import { answer, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 16 * 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => decide(uuid(parsed.value?.approval_id), parsed.value.decision, parsed.value.response));
}
