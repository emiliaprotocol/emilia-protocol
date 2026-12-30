// SPDX-License-Identifier: Apache-2.0
import type { CSSProperties } from 'react';
import Link from 'next/link';
import { color, font } from '@/lib/tokens';

const mono: CSSProperties = { fontFamily: font.mono, color: color.t1 };

/** What a page with a pinned issuer key also has to say: whose receipts count, and where to find the value. */
export default function ReceiptAudienceNote({ style }: { style?: CSSProperties }) {
  return (
    <p style={style}>
      <span style={mono}>audience</span> says whose receipts you accept. The hosted EMILIA service signs for all its
      customers with one key and names the customer in every receipt:{' '}
      <span style={mono}>ep:org:&lt;organization id&gt;:&lt;environment&gt;</span>. Your value is in the answer that issues
      a Cloud API key (<span style={mono}>receipt_audience</span>) and in the answer to every receipt you create
      (<span style={mono}>audience</span>). Until you set it, every receipt that names an audience is refused. The{' '}
      <Link href="/spec/trust-receipt" style={{ color: color.gold, textDecoration: 'underline', textUnderlineOffset: 3 }}>receipt format</Link> has the rules.
    </p>
  );
}
