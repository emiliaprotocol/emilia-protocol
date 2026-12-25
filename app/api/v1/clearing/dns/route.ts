// SPDX-License-Identifier: Apache-2.0
// The lines a company's DNS shows now, and who runs that DNS. For setting up.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { answer, dnsLines } from '@/lib/clearing/service';

export async function GET(request: NextRequest): Promise<Response> {
  return answer(() => dnsLines(new URL(request.url).searchParams.get('company')), 'We could not read the DNS just now. Try again in a minute.');
}
