// SPDX-License-Identifier: Apache-2.0
// Says that a company shows this key in its own domain now, for a request we never see. For anyone.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { readEpJson } from '@/lib/http/route-body';
import { seen } from '@/lib/exchange/signed';
import { answer } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 2 * 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => seen(parsed.value ?? {}));
}
