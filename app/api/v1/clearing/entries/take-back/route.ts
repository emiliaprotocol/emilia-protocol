// SPDX-License-Identifier: Apache-2.0
// The company ends entries it signed before.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { signedCall, takeBack } from '@/lib/clearing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return signedCall(request, takeBack, { most: 512 * 1024 });
}
