// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from 'next';
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import Desk from '@/components/clearing/desk/Desk';
import css from '@/components/clearing/desk/desk.module.css';
import '../clearing.css';

export const metadata: Metadata = { title: 'Your desk | EMILIA', robots: { index: false, follow: false } };

export default function Page() {
  return <div className={css.page}><SiteNav /><main><Desk /></main><SiteFooter /></div>;
}
