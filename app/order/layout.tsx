import type { Metadata } from 'next';
import type { ReactNode } from 'react';

export const metadata: Metadata = {
  title: 'Check an order from an AI agent',
  description: 'See who authorized an order, what they approved, and whether it still stands. Then accept it. Free, with no account.',
  referrer: 'no-referrer',
};

export default function OrderLayout({ children }: { children: ReactNode }) {
  return children;
}
