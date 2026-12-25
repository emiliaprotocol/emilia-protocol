// SPDX-License-Identifier: Apache-2.0
// What anybody may know about a company: the key lines in its DNS and whether it is here.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { company } from '@/lib/clearing/service';

export async function GET(request: NextRequest): Promise<Response> {
  return company(new URL(request.url).searchParams.get('company'));
}
