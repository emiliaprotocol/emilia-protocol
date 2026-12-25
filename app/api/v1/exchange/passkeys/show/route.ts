// SPDX-License-Identifier: Apache-2.0
// Who a passkey link is for, and what the browser needs to make the passkey.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { readEpJson } from '@/lib/http/route-body';
import { invitation } from '@/lib/exchange/passkeys';
import { answer } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 32 * 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => invitation(parsed.value?.invite));
}
