// SPDX-License-Identifier: Apache-2.0
// A company joins by signing this call with a key that is in its DNS. There is nothing else to fill in.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { join, signedCall } from '@/lib/clearing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return signedCall(request, join);
}
