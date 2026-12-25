import type { Metadata } from 'next';
import type { ReactNode } from 'react';

export const metadata: Metadata = {
  title: 'Sign orders in your company’s name',
  description: 'Give your suppliers a way to tell your orders from fake ones. Signed with your own key, checked against your own web domain. Free, with no account.',
  referrer: 'no-referrer',
};

export default function SignLayout({ children }: { children: ReactNode }) {
  return children;
}
