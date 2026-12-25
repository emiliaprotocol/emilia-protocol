// SPDX-License-Identifier: Apache-2.0
// Whoever holds the link accepts or declines the order.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { readEpJson } from '@/lib/http/route-body';
import { respond } from '@/lib/exchange/orders';
import { answer } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 4 * 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => respond(parsed.value ?? {}), 'We cannot tell whether your answer was saved. Try again to find out.');
}
