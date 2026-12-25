import type { Metadata } from 'next';
import type { ReactNode } from 'react';

export const metadata: Metadata = {
  title: 'Is this order real?',
  description: 'See whether the company really stands behind an order from a person or an AI agent before you ship. Free, with no account.',
  referrer: 'no-referrer',
};

export default function OrderLayout({ children }: { children: ReactNode }) {
  return children;
}
