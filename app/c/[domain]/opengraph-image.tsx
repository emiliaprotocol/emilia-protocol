// SPDX-License-Identifier: Apache-2.0
// What shows when somebody shares a badge link. It says what the page does, and vouches for nobody.
import { ImageResponse } from 'next/og';
import { sealPaths } from '@/lib/clearing/seal';
import { normalizeDomain } from '@/lib/standing/domain-name';

export const size = { width: 1200, height: 630 };
export const contentType = 'image/png';
export const alt = 'Check an order in the EMILIA Clearinghouse';

export default async function Image({ params }: { params: Promise<{ domain: string }> }) {
  const domain = normalizeDomain((await params).domain) ?? '';
  return new ImageResponse(
    <div style={{ width: '100%', height: '100%', display: 'flex', flexDirection: 'column', justifyContent: 'space-between', padding: '60px 68px', background: '#04110d', color: '#ffffff' }}>
      <svg width="860" height="860" viewBox="-100 -100 200 200" fill="none" stroke="url(#ink)" strokeWidth="0.34" style={{ position: 'absolute', left: 560, top: -115 }}>
        <defs>
          <linearGradient id="ink" gradientUnits="userSpaceOnUse" x1="-70" y1="-80" x2="60" y2="90">
            <stop offset="0" stopColor="#1f8a63" /><stop offset="0.45" stopColor="#5fd3a0" /><stop offset="0.7" stopColor="#e9c77b" /><stop offset="1" stopColor="#c9603a" />
          </linearGradient>
        </defs>
        {sealPaths(domain, 30, 720).map((d) => <path key={d} d={d} />)}
      </svg>
      <div style={{ position: 'absolute', left: 0, top: 0, width: 1200, height: 630, display: 'flex', background: 'linear-gradient(90deg, rgba(4,17,13,.94) 30%, rgba(4,17,13,.55) 60%, rgba(4,17,13,0) 85%)' }} />
      <div style={{ fontSize: 32 }}>EMILIA Clearinghouse</div>
      <div style={{ display: 'flex', flexDirection: 'column' }}>
        <div style={{ fontSize: 58 }}>Check an order from</div>
        <div style={{ fontSize: domain.length > 26 ? 52 : domain.length > 18 ? 72 : 92, color: '#8fe0ba', marginTop: 10, wordBreak: 'break-all' }}>{domain}</div>
      </div>
    </div>,
    size,
  );
}
