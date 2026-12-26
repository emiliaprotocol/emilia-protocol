// SPDX-License-Identifier: Apache-2.0
import { discoveryMetadata } from '@/lib/discovery-metadata';
import type { Metadata } from 'next';
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import Join from '@/components/clearing/desk/Join';
import css from '@/components/clearing/desk/desk.module.css';
import '../clearing.css';

export const metadata: Metadata = discoveryMetadata({
  title: 'Register Your Company for Purchase Order Verification | EMILIA',
  description: 'Register your signing key through your company domain so suppliers can check the orders and bank details you sign.',
  alternates: { canonical: '/join' },
});

export default function Page() {
  return <div className={css.page}><SiteNav /><main><Join /></main><SiteFooter /></div>;
}
