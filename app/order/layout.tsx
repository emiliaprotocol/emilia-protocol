import { discoveryMetadata } from '@/lib/discovery-metadata';
import type { Metadata } from 'next';
import type { ReactNode } from 'react';

export const metadata: Metadata = discoveryMetadata({
  title: 'Review a Signed Order | EMILIA Exchange',
  description: 'See whether the company really stands behind an order from a person or an AI agent before you ship. Free, with no account.',
  referrer: 'no-referrer',
  alternates: { canonical: '/order' },
});

export default function OrderLayout({ children }: { children: ReactNode }) {
  return children;
}
