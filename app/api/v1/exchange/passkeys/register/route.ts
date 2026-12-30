// SPDX-License-Identifier: Apache-2.0
// Store the new passkey. It replaces the person's earlier one, which has to confirm it.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { readEpJson } from '@/lib/http/route-body';
import { register } from '@/lib/exchange/passkeys';
import { answer } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 32 * 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => register(parsed.value?.invite, parsed.value?.response, parsed.value?.confirmation));
}
