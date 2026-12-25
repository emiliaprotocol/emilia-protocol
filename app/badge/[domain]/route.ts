// SPDX-License-Identifier: Apache-2.0
// The badge of one company that joined, read from its DNS each time, so it stops when the key leaves.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { badgeSvg, type BadgeState } from '@/lib/clearing/badge';
import { badgeLive } from '@/lib/clearing/service';
import { normalizeDomain } from '@/lib/standing/domain-name';

export async function GET(request: NextRequest, { params }: { params: Promise<{ domain: string }> }): Promise<Response> {
  const company = normalizeDomain((await params).domain);
  if (!company) return new Response('Not found', { status: 404 });
  // When DNS or the database does not answer, the badge says neither that it is on nor that it is off.
  const state: BadgeState = await badgeLive(company).then((live) => (live ? 'live' : 'off'), () => 'unknown');
  return new Response(badgeSvg(company, state, new URL(request.url).searchParams.get('tone') === 'dark' ? 'dark' : 'light'), {
    headers: {
      'content-type': 'image/svg+xml; charset=utf-8',
      'cache-control': state === 'unknown' ? 'public, max-age=30, s-maxage=30' : 'public, max-age=300, s-maxage=300',
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
      'cross-origin-resource-policy': 'cross-origin',
      'x-content-type-options': 'nosniff',
    },
  });
}
