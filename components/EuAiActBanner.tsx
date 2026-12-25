'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useEffect, useState } from 'react';
import { isClearinghouse } from '@/components/clearing/pages';

// Regulation (EU) 2026/1744 is now adopted. Annex III high-risk obligations
// apply from Dec 2, 2027; Annex I product-integrated high-risk obligations apply
// from Aug 2, 2028. We do not claim the law mandates an EMILIA receipt.
// Dismiss key bumped so users who dismissed the provisional notice see the
// corrected status once.
const DISMISS_KEY = 'ep_euaiact_banner_dismissed_v3';


type Props = Record<string, never>;

export default function EuAiActBanner({}: Props) {
  const [show, setShow] = useState<boolean>(false);
  const pathname = usePathname();
  // The clearinghouse has nothing to do with this notice.
  const suppressed = pathname?.startsWith('/mobile/') || pathname === '/' || isClearinghouse(pathname ?? '');

  // Client-only — avoids SSR/hydration mismatch and lets us read the
  // per-browser dismissal flag without flashing for dismissed users.
  useEffect(() => {
    if (suppressed) return undefined;
    let cancelled = false;
    Promise.resolve().then(() => {
      if (cancelled) return;
      try {
        if (localStorage.getItem(DISMISS_KEY) === '1') return;
      } catch { /* private mode — show anyway */ }
      setShow(true);
    });
    return () => { cancelled = true; };
  }, [suppressed]);

  if (suppressed || !show) return null;

  const dismiss = (): void => {
    try { localStorage.setItem(DISMISS_KEY, '1'); } catch { /* ignore */ }
    setShow(false);
  };

  return (
    <div id="ep-eu-ai-act-banner" className="ep-eu-banner" style={{
      width: '100%', boxSizing: 'border-box',
      background: '#0e1f1a', color: '#fbfdfb',
      borderBottom: '1px solid rgba(127,208,168,0.35)',
      display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 14,
      padding: '9px 44px 9px 16px', position: 'relative',
      fontFamily: "ui-monospace, 'SF Mono', Menlo, Consolas, monospace", fontSize: 12.5, letterSpacing: 0.2,
    }}>
      <span style={{ width: 6, height: 6, borderRadius: '50%', background: '#8fd0ae', flexShrink: 0 }} className="ep-pulse-dot ep-eu-banner-dot" />
      <Link href="/eu-ai-act" className="ep-eu-banner-link" style={{ color: '#fbfdfb', textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', justifyContent: 'center' }}>
        <span className="ep-eu-banner-label" style={{ color: '#8fd0ae', fontWeight: 600, textTransform: 'uppercase', letterSpacing: 1 }}>EU AI Act</span>
        <span className="ep-eu-banner-message" style={{ color: 'rgba(251,253,251,0.85)' }}>
          adopted high-risk timeline: <strong style={{ color: '#fbfdfb' }}>Annex III Dec 2, 2027</strong> · product-integrated Aug 2, 2028
        </span>
        <span className="ep-eu-banner-arrow" style={{ color: '#8fd0ae' }}>&rarr;</span>
      </Link>
      <button
        className="ep-eu-banner-close"
        onClick={dismiss}
        aria-label="Dismiss EU AI Act notice"
        style={{
          position: 'absolute', right: 12, top: '50%', transform: 'translateY(-50%)',
          background: 'none', border: 'none', color: 'rgba(251,253,251,0.5)',
          cursor: 'pointer', fontSize: 15, lineHeight: 1, padding: 4,
        }}
      >&times;</button>
    </div>
  );
}
