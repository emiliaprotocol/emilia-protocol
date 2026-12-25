// SPDX-License-Identifier: Apache-2.0
// What the order page shows, once the reader has typed the buying company.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { readEpJson } from '@/lib/http/route-body';
import { show } from '@/lib/exchange/orders';
import { answer } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 4 * 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => show(parsed.value ?? {}));
}
