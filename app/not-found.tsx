// SPDX-License-Identifier: Apache-2.0
import type React from 'react';
import Link from 'next/link';
import type { Metadata } from 'next';
import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import Stage, { SealShows } from '@/components/clearing/Stage';
import css from '@/components/home/site.module.css';

const SCENES = [{ wide: { x: 0, y: 0, scale: 1.1, tiltX: 0.3, tiltY: 0.15 }, narrow: { x: 0, y: 0, scale: 1.3, tiltX: 0.3, tiltY: 0.15 } }];

export const metadata: Metadata = { title: 'Page not found | EMILIA Clearinghouse' };

export default function NotFound(): React.ReactElement {
  return (
    <div>
      <SiteNav activePage="" />
      <main className={css.page}>
        <Stage address="nothing.here" scenes={SCENES} className={css.last}><section className={`${css.wrap} ${css.closing}`} aria-labelledby="missing-title">
          <SealShows tone="no" />
          <h1 id="missing-title">There is no page here</h1>
          <p className={css.lead}>The address may be mistyped, or the page may have moved.</p>
          <div className={css.actions}>
            <a className={css.primary} href="/check">Check an order</a>
            <Link className={css.secondary} href="/">Go to the home page</Link>
          </div>
        </section></Stage>
      </main>
      <SiteFooter />
    </div>
  );
}
