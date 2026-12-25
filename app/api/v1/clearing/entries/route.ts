// SPDX-License-Identifier: Apache-2.0
// The orders and bank accounts a company says are its own. An AI agent's key may
// add the orders it signed itself, and nothing more.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { addEntries, deskEntries, signedCall } from '@/lib/clearing/service';

export async function GET(request: NextRequest): Promise<Response> {
  return signedCall(request, (who) => deskEntries(who, new URL(request.url).searchParams.get('after')));
}

export async function POST(request: NextRequest): Promise<Response> {
  return signedCall(request, addEntries, { most: 1200 * 1024, agents: true });
}
