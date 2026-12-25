// SPDX-License-Identifier: Apache-2.0
// The page a company's badge links to.
import type { Metadata } from 'next';
import { notFound, redirect } from 'next/navigation';
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import css from '@/components/clearing/check.module.css';
import { normalizeDomain } from '@/lib/standing/domain-name';
import CompanyPage from './CompanyPage';

type Props = { params: Promise<{ domain: string }> };

async function address(params: Props['params']): Promise<{ given: string; domain: string }> {
  const given = (await params).domain;
  let domain: string | null = null;
  try { domain = normalizeDomain(decodeURIComponent(given)); } catch { /* A broken % sign is no web address. */ }
  if (!domain) notFound();
  return { given, domain };
}

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { domain } = await address(params);
  const description = `See whether ${domain} signed an order or bank details. Free, with no account.`;
  // Anyone can make up an address here, so none of these pages goes into a search index.
  return {
    title: `Check an order from ${domain}`, description, referrer: 'no-referrer', robots: { index: false, follow: true },
    openGraph: { title: `Check an order from ${domain}`, description },
    twitter: { card: 'summary_large_image', title: `Check an order from ${domain}`, description },
  };
}

export default async function Page({ params }: Props) {
  const { given, domain } = await address(params);
  if (given !== domain) redirect(`/c/${domain}`);
  return <div className={css.page}><SiteNav /><CompanyPage key={domain} domain={domain} /><SiteFooter /></div>;
}
