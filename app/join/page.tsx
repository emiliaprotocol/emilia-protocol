// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from 'next';
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import Join from '@/components/clearing/desk/Join';
import css from '@/components/clearing/desk/desk.module.css';
import '../clearing.css';

export const metadata: Metadata = {
  title: 'Join the clearinghouse | EMILIA',
  description: 'Put one line in your web domain, then anyone can check that an order or your bank details really come from you.',
};

export default function Page() {
  return <div className={css.page}><SiteNav /><main><Join /></main><SiteFooter /></div>;
}
