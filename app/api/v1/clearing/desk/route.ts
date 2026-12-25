// SPDX-License-Identifier: Apache-2.0
// What a company sees about itself: its plan, how often it was asked about, and reports.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { desk, signedCall } from '@/lib/clearing/service';

export async function GET(request: NextRequest): Promise<Response> {
  return signedCall(request, desk);
}
