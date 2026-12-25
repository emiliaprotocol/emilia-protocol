// SPDX-License-Identifier: Apache-2.0
// Does this order or bank account belong to this company? Free, and needs no account.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { answer, check, readBody } from '@/lib/clearing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return answer(async () => {
    const body = await readBody(request, 4 * 1024);
    return body instanceof Response ? body : check(body.value);
  }, 'We could not check this just now, so this is no answer about the order. Do not act on it until it clears. Try again.');
}
