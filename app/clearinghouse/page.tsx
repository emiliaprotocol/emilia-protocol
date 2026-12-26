// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from 'next';
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import ClearinghouseHome from '@/components/home/ClearinghouseHome';

const TITLE = 'Purchase Order Verification for Suppliers | EMILIA Clearinghouse';
const DESCRIPTION = 'Anyone can send an order or new bank details in your company’s name. Put your real ones in the clearinghouse, and anyone can check them, free.';

export const metadata: Metadata = {
  title: { absolute: TITLE },
  description: DESCRIPTION,
  alternates: { canonical: '/clearinghouse' },
  openGraph: { title: TITLE, description: DESCRIPTION, url: 'https://www.emiliaprotocol.ai/clearinghouse', type: 'website', images: ['/clearinghouse/opengraph-image'] },
  twitter: { card: 'summary_large_image', title: TITLE, description: DESCRIPTION, images: ['/clearinghouse/opengraph-image'] },
};

export default function ClearinghousePage(): React.ReactElement {
  return (
    <div>
      <SiteNav activePage="Clearinghouse" />
      <main><ClearinghouseHome /></main>
      <SiteFooter />
    </div>
  );
}
