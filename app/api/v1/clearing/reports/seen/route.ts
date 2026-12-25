// SPDX-License-Identifier: Apache-2.0
// The company marks reports as read.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { reportsSeen, signedCall } from '@/lib/clearing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return signedCall(request, reportsSeen);
}
