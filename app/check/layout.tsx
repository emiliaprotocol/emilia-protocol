// SPDX-License-Identifier: Apache-2.0
import { discoveryMetadata } from '@/lib/discovery-metadata';
import type { Metadata } from 'next';
import type { ReactNode } from 'react';
import '../clearing.css';

export const metadata: Metadata = discoveryMetadata({
  title: 'Check a Purchase Order or Bank Details | EMILIA',
  description: 'Check for reported fraud domains and compare order or bank details with a company’s signed records. Free for suppliers. No account needed.',
  referrer: 'no-referrer',
  alternates: { canonical: '/check' },
});

export default function CheckLayout({ children }: { children: ReactNode }) {
  return children;
}
