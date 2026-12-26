import type { Metadata } from 'next';
import HomePageClient from './HomePageClient';

const TITLE = 'EMILIA Protocol | AI Agent Authorization and Order Verification';
const DESCRIPTION =
  'EMILIA is an open protocol for checking who approved something, and exactly what they approved, before an order ships, a payment leaves or an AI agent acts.';

export const metadata: Metadata = {
  title: { absolute: TITLE },
  description: DESCRIPTION,
  alternates: { canonical: '/' },
  openGraph: {
    title: TITLE,
    description: DESCRIPTION,
    url: 'https://www.emiliaprotocol.ai/',
    type: 'website',
    images: [
      {
        url: '/opengraph-image',
        width: 1200,
        height: 630,
        alt: 'EMILIA Protocol: Don’t take its word for it. A seal of fine green and gold lines.',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: TITLE,
    description: DESCRIPTION,
    images: ['/twitter-image'],
  },
};

export default function HomePage(): React.ReactElement {
  return <HomePageClient />;
}
