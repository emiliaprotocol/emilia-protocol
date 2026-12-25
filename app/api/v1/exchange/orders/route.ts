// SPDX-License-Identifier: Apache-2.0
// An agent offers one signed order to a company that has no account here, and
// gets the link to send. Asking again says what became of it.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { readEpJson } from '@/lib/http/route-body';
import { offer } from '@/lib/exchange/orders';
import { answer } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 32 * 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => offer(parsed.value ?? {}));
}
