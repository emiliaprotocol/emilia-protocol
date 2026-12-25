// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from 'next';
import type { ReactNode } from 'react';
import '../clearing.css';

export const metadata: Metadata = {
  title: 'Is this order really from them?',
  description: 'Check an order or bank details against what the company itself signed. Free, with no account.',
  referrer: 'no-referrer',
};

export default function CheckLayout({ children }: { children: ReactNode }) {
  return children;
}
