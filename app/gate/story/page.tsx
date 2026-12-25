// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from 'next';
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import { NewHireStory } from '@/components/home/NewHireStory';

const TITLE = 'Hire the AI. Keep Your Rules. | EMILIA Gate';
const DESCRIPTION = 'A short story about an AI that pays the bills, and the gate it can’t go around.';

export const metadata: Metadata = {
  title: { absolute: TITLE },
  description: DESCRIPTION,
  alternates: { canonical: '/gate/story' },
  openGraph: { title: TITLE, description: DESCRIPTION, url: 'https://www.emiliaprotocol.ai/gate/story', type: 'website', images: ['/opengraph-image'] },
};

export default function GateStoryPage(): React.ReactElement {
  return (
    <div>
      <SiteNav activePage="gate" />
      <main><NewHireStory /></main>
      <SiteFooter />
    </div>
  );
}
