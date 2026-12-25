'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { CLEARINGHOUSE_LINKS, isClearinghouse } from '@/components/clearing/pages';
import { Seal } from '@/components/clearing/ui';

type NavLink = [string, string];

const NAV_LINKS: NavLink[] = [
  ['/clearinghouse', 'Clearinghouse'],
  ['/products', 'Products'],
  ['/use-cases', 'Solutions'],
  ['/protocol', 'Protocol'],
  ['/proof', 'Proof'],
  ['/docs', 'Developers'],
  ['/pricing', 'Pricing'],
];

const ACCOUNT_LINKS = {
  contact: ['/contact', 'Contact'] as NavLink,
  check: ['/check', 'Check an order'] as NavLink,
  desk: ['/desk', 'Your desk'] as NavLink,
  join: ['/join', 'Protect your name'] as NavLink,
};

/** Pages that belong to Products in the menu. */
const PRODUCT_NAV_KEYS = new Set(['products', 'workforce', 'brain', 'authority-brain', 'gate', 'host', 'approver', 'assurance']);

type SiteNavProps = {
  activePage?: string;
};

export default function SiteNav({ activePage }: SiteNavProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const mobileMenuRef = useRef<HTMLElement>(null);
  const mobileToggleRef = useRef<HTMLButtonElement>(null);
  const pathname = usePathname();
  const activeKey = activePage?.replace(/^\/+/, '').toLowerCase();
  const product = isClearinghouse(pathname ?? '');
  const linkIsActive = ([href, label]: NavLink): boolean => (
    href === pathname
    || (href === '/clearinghouse' && product)
    || (href === '/products' && Boolean(activeKey && PRODUCT_NAV_KEYS.has(activeKey)))
    || (!product && (href.slice(1) === activeKey || label.toLowerCase() === activeKey))
  );
  const link = ([href, label]: NavLink, className?: string) => (
    <a
      key={href}
      href={href}
      className={className}
      data-active={linkIsActive([href, label]) ? 'true' : undefined}
      aria-current={href === pathname ? 'page' : linkIsActive([href, label]) ? 'true' : undefined}
      onClick={() => setMobileOpen(false)}
    >{label}</a>
  );

  useEffect(() => {
    const read = (): void => setScrolled(window.scrollY > 24);
    read();
    window.addEventListener('scroll', read, { passive: true });
    return () => window.removeEventListener('scroll', read);
  }, []);

  useEffect(() => {
    if (!mobileOpen) return undefined;

    const previousOverflow = document.body.style.overflow;
    const mobileToggle = mobileToggleRef.current;
    document.body.style.overflow = 'hidden';

    const focusable = Array.from(
      mobileMenuRef.current?.querySelectorAll<HTMLElement>('a[href], button:not([disabled])') ?? [],
    );
    focusable[0]?.focus();

    const closeOnEscape = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') setMobileOpen(false);
      if (event.key !== 'Tab' || focusable.length === 0) return;

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener('keydown', closeOnEscape);

    return () => {
      document.body.style.overflow = previousOverflow;
      window.removeEventListener('keydown', closeOnEscape);
      mobileToggle?.focus();
    };
  }, [mobileOpen]);

  return (
    <>
    <header className="ep-site-header" data-product={product ? '' : undefined} data-scrolled={scrolled || mobileOpen ? '' : undefined}>
      <nav aria-label="Primary" className="ep-nav">
        <div className="ep-nav-shell">
          <Link href="/" className="ep-logo-link">
            <Seal address="emiliaprotocol.ai" size={28} />
            <span>EMILIA Protocol</span>
          </Link>

          <div className="ep-nav-links">
            {NAV_LINKS.map((item) => link(item, 'ep-nav-link'))}
          </div>

          <div className="ep-nav-actions">
            {link(ACCOUNT_LINKS.contact, 'ep-nav-desk')}
            {!product && link(ACCOUNT_LINKS.check, 'ep-nav-join')}

            <button
              ref={mobileToggleRef}
              type="button"
              className="ep-mobile-toggle"
              onClick={() => setMobileOpen(v => !v)}
              aria-label={mobileOpen ? 'Close menu' : 'Open menu'}
              aria-expanded={mobileOpen}
              aria-controls="ep-mobile-navigation"
            >
              {mobileOpen ? (
                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true"><path d="M18 6L6 18M6 6l12 12"/></svg>
              ) : (
                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true"><path d="M3 12h18M3 6h18M3 18h18"/></svg>
              )}
            </button>
          </div>
        </div>
      </nav>

      <nav
        ref={mobileMenuRef}
        id="ep-mobile-navigation"
        className="ep-mobile-menu"
        data-open={mobileOpen ? 'true' : undefined}
        aria-label="Mobile primary"
        aria-hidden={!mobileOpen}
      >
        {product && (
          <div className="ep-mobile-product">
            {[...CLEARINGHOUSE_LINKS, ACCOUNT_LINKS.desk].map((item) => link(item))}
          </div>
        )}
        {NAV_LINKS.map((item) => link(item))}
        {link(ACCOUNT_LINKS.contact)}
        {product ? link(ACCOUNT_LINKS.join, 'ep-nav-join') : link(ACCOUNT_LINKS.check, 'ep-nav-join')}
      </nav>
    </header>
    {product && (
      <nav aria-label="Clearinghouse" className="ep-product-bar" data-scrolled={scrolled ? '' : undefined}>
        <div className="ep-nav-shell">
          <Link href="/clearinghouse" className="ep-product-name" aria-current={pathname === '/clearinghouse' ? 'page' : undefined}>Clearinghouse</Link>
          <div className="ep-nav-links">
            {CLEARINGHOUSE_LINKS.map((item) => link(item, 'ep-nav-link'))}
          </div>
          <div className="ep-nav-actions">
            {link(ACCOUNT_LINKS.desk, 'ep-nav-desk')}
            {link(ACCOUNT_LINKS.join, 'ep-nav-join')}
          </div>
        </div>
      </nav>
    )}
    </>
  );
}
