// SPDX-License-Identifier: Apache-2.0
// Stripe says here that a company paid, or stopped paying.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { billingEvent } from '@/lib/clearing/billing';

export async function POST(request: NextRequest): Promise<Response> {
  return billingEvent(request);
}
