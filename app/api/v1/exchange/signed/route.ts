// SPDX-License-Identifier: Apache-2.0
// Whoever holds a request that a company signed itself accepts it here, or asks whether it was accepted.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { readEpJson } from '@/lib/http/route-body';
import { signed } from '@/lib/exchange/signed';
import { answer } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 20 * 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => signed(parsed.value ?? {}), 'We cannot tell whether your answer was saved. Try again to find out.');
}
