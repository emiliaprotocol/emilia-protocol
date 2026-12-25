// SPDX-License-Identifier: Apache-2.0
// Tells a company that somebody used its name. Only that company reads it.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { answer, readBody, report } from '@/lib/clearing/service';
import { getClientIP } from '@/lib/rate-limit';

export async function POST(request: NextRequest): Promise<Response> {
  return answer(async () => {
    const body = await readBody(request, 16 * 1024);
    return body instanceof Response ? body : report(body.value, getClientIP(request));
  }, 'We could not send this just now. Try again, or call the company on a number you already have.');
}
