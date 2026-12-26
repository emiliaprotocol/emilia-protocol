// SPDX-License-Identifier: Apache-2.0
/**
 * Web addresses that an organization itself has published as fakes used in its
 * name, and where it tells suppliers to send an order they doubt. Every line
 * stands on the notice named beside it, word for word, read on the day given.
 * Nothing is here because we think so.
 *
 * Left out on purpose: free-mail addresses, addresses of other companies (a
 * thief may have broken into an honest one), addresses a notice gives only as
 * an illustration, phone numbers and people's names.
 */
import { registrableName } from './look-alike.js';

export interface Notice {
  /** The organization's own web address. */
  real: string;
  name: string;
  /** Its own page that says so. */
  source: string;
  /** The day we read that page. */
  read: string;
  /** The date the notice gives for itself, as it stands there. */
  updated: string | null;
  /** Where the notice tells suppliers to send an order they doubt. */
  verify: string | null;
  /** Addresses the notice says were used in the organization's name. */
  fakes: string[];
}

export const NOTICES: readonly Notice[] = [
  {
    real: 'westernu.edu',
    name: 'Western University of Health Sciences',
    source: 'https://www.westernu.edu/media/business/pdfs/notice-of-purchase-order-fraud.pdf',
    read: '2026-12-25',
    updated: '23 June 2026',
    verify: 'point@westernu.edu',
    fakes: ['westerns-edu.org', 'westernsedu.org', 'westernsuedu.org', 'procurement-westernuedu.org', 'procurement-westemu-edu.org', 'westernuni-edu.org', 'westernu-edu.us',
      'westernuni.org', 'westernuni-edu.us', 'westerun-edu.us', 'westernu-edu.org', 'westenun.org', 'westernu-edu.net', 'westernu-edu.com'],
  },
  {
    real: 'bath.ac.uk',
    name: 'University of Bath',
    source: 'https://www.bath.ac.uk/announcements/scam-fraudulent-purchase-orders/',
    read: '2026-12-25',
    updated: '9 December 2024',
    verify: 'procurement@bath.ac.uk',
    fakes: ['bathac.co.uk', 'bathac-edu.co.uk', 'bathac-procurement.co.uk'],
  },
  {
    real: 'bradford.ac.uk',
    name: 'University of Bradford',
    source: 'https://www.bradford.ac.uk/business-community/working-with-businesses/procurement/fraudulent-purchase',
    read: '2026-12-25',
    updated: null,
    verify: null,
    fakes: ['bradfordac.co.uk'],
  },
  {
    real: 'utah.edu',
    name: 'University of Utah',
    source: 'https://www.purchasing.utah.edu/notice-to-suppliers/',
    read: '2026-12-25',
    updated: null,
    verify: null,
    fakes: ['purchasingutah-edu.com', 'universityofutah.net'],
  },
  {
    real: 'york.ac.uk',
    name: 'University of York',
    source: 'https://www.york.ac.uk/about/departments/support-and-admin/finance/information-for-suppliers/fraudulent-purchase-orders/',
    read: '2026-12-25',
    updated: null,
    verify: 'procurement@york.ac.uk',
    fakes: ['yorkac.co.uk'],
  },
  {
    real: 'nottingham.ac.uk',
    name: 'University of Nottingham',
    source: 'https://www.nottingham.ac.uk/fabs/procurement/supplier-zone/fraud.aspx',
    read: '2026-12-25',
    updated: null,
    verify: 'procurement@nottingham.ac.uk',
    fakes: ['nottingham-ac.co.uk'],
  },
  {
    real: 'nara.gov',
    name: 'National Archives and Records Administration',
    source: 'https://www.archives.gov/news/articles/fraud-alert',
    read: '2026-12-25',
    updated: '10 July 2019',
    verify: null,
    fakes: ['nara-gov.org', 'nara-gov.us'],
  },
  {
    real: 'southlake.ca',
    name: 'Southlake Health',
    source: 'https://southlake.ca/news/southlake-health-warns-public-about-fraudulent-domains-impersonating-the-organization/',
    read: '2026-12-25',
    updated: '12 May 2026',
    verify: null,
    fakes: ['southlakeregionalproject.ca', 'southlakeprojects.ca'],
  },
  {
    real: 'instrumart.com',
    name: 'Instrumart',
    source: 'https://www.instrumart.com/pages/530/fraud-prevention-faqs',
    read: '2026-12-25',
    updated: null,
    verify: 'credit@instrumart.com',
    fakes: ['instrumart.cam', 'instrumarts.com', 'instruimart.com', 'lnstrumart.com', 'instrumartinc.com'],
  },
  // These name no fake address. They say which address is theirs and where to ask.
  {
    real: 'glasgow.ac.uk',
    name: 'University of Glasgow',
    source: 'https://www.gla.ac.uk/media/Media_738845_smxx.pdf',
    read: '2026-12-25',
    updated: null,
    verify: null,
    fakes: [],
  },
  {
    real: 'reading.ac.uk',
    name: 'University of Reading',
    source: 'https://www.reading.ac.uk/procurement/information-for-suppliers/fraudulent-emails-and-purchase-orders',
    read: '2026-12-25',
    updated: null,
    verify: 'procurement@reading.ac.uk',
    fakes: [],
  },
  {
    real: 'lincoln.ac.uk',
    name: 'University of Lincoln',
    source: 'https://finance.blogs.lincoln.ac.uk/test/',
    read: '2026-12-25',
    updated: null,
    verify: 'procurement@lincoln.ac.uk',
    fakes: [],
  },
  {
    real: 'auckland.ac.nz',
    name: 'University of Auckland',
    source: 'https://www.auckland.ac.nz/en/about-us/about-the-university/the-university/procurement/scam-fraudulent-emails-purchase-orders.html',
    read: '2026-12-25',
    updated: '3 November 2025',
    verify: 'stc@auckland.ac.nz',
    fakes: [],
  },
  {
    real: 'uwindsor.ca',
    name: 'University of Windsor',
    source: 'https://www.uwindsor.ca/finance/node/796',
    read: '2026-12-25',
    updated: null,
    verify: 'procurement@uwindsor.ca',
    fakes: [],
  },
  {
    real: 'du.edu',
    name: 'University of Denver',
    source: 'https://www.du.edu/sharedservices/vendors',
    read: '2026-12-25',
    updated: null,
    verify: 'procurement@du.edu',
    fakes: [],
  },
  {
    real: 'usc.edu',
    name: 'University of Southern California',
    source: 'https://suppliers.usc.edu/?p=204',
    read: '2026-12-25',
    updated: null,
    verify: 'purchasing@usc.edu',
    fakes: [],
  },
  {
    real: 'snhu.edu',
    name: 'Southern New Hampshire University',
    source: 'https://www.snhu.edu/-/media/files/pdfs/fraud-purchase-orders-snhu.ashx',
    read: '2026-12-25',
    updated: null,
    verify: 'sourcing@snhu.edu',
    fakes: [],
  },
];

const BY_FAKE = new Map<string, Notice>(NOTICES.flatMap((notice) => notice.fakes.map((fake) => [fake, notice] as const)));
const BY_REAL = new Map<string, Notice>(NOTICES.map((notice) => [notice.real, notice] as const));

/** Every published fake, with the notice that names it. */
export const PUBLISHED_FAKES: readonly { address: string; notice: Notice }[] = [...BY_FAKE].map(([address, notice]) => ({ address, notice }));

/** The notice that names this address, or a name under it, as a fake. `address` is the one the notice names. */
export function publishedFake(domain: string): { address: string; notice: Notice } | null {
  const asked = domain.toLowerCase();
  for (const address of [asked, registrableName(asked).registrable]) {
    const notice = BY_FAKE.get(address);
    if (notice) return { address, notice };
  }
  return null;
}

/** The organization's own notice, when this is its real address or a name under it. */
export function noticeOf(domain: string): Notice | null {
  const asked = domain.toLowerCase();
  return BY_REAL.get(asked) ?? BY_REAL.get(registrableName(asked).registrable) ?? null;
}
