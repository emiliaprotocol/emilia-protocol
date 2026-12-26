import type { Metadata } from 'next';
import { headers } from 'next/headers';
import EuAiActBanner from '@/components/EuAiActBanner';
import { ENTITY } from '@/lib/site-config';
import './ep.css';
import './clearing.css';

// Site-wide SEO metadata. Per-page `export const metadata` overrides the
// fields it sets and inherits the rest. Open Graph + Twitter defaults give
// every share a consistent card; per-page metadata overrides title and
// description for shares of specific routes.
const TITLE = 'EMILIA Protocol | Don’t take its word for it.';
const DESCRIPTION =
  'EMILIA is an open protocol for checking who approved something, and exactly what they approved, before an order ships, a payment leaves or an AI agent acts.';
const CARD_ALT = 'EMILIA Protocol: Don’t take its word for it. A seal of fine green and gold lines.';

export const metadata: Metadata = {
  metadataBase: new URL('https://www.emiliaprotocol.ai'),
  title: {
    default: TITLE,
    template: '%s',
  },
  description: DESCRIPTION,
  applicationName: 'EMILIA Protocol',
  authors: [{ name: 'EMILIA', url: 'https://www.emiliaprotocol.ai' }],
  creator: 'EMILIA',
  publisher: 'EMILIA',
  openGraph: {
    type: 'website',
    locale: 'en_US',
    url: 'https://www.emiliaprotocol.ai',
    siteName: 'EMILIA Protocol',
    title: TITLE,
    description: DESCRIPTION,
    images: [
      {
        url: '/opengraph-image',
        width: 1200,
        height: 630,
        alt: CARD_ALT,
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: TITLE,
    description: DESCRIPTION,
    images: ['/twitter-image'],
  },
  robots: {
    index: true,
    follow: true,
    googleBot: {
      index: true,
      follow: true,
      'max-image-preview': 'large',
      'max-snippet': -1,
      'max-video-preview': -1,
    },
  },
  icons: {
    icon: [
      { url: '/favicon.svg', type: 'image/svg+xml', sizes: 'any' },
      { url: '/favicon.ico', sizes: '48x48' },
    ],
  },
  category: 'technology',
};

// Site-wide JSON-LD Organization + WebSite schema. Embedded in the root
// layout so every page inherits it. Stable @ids let route-level structured
// data refer back to the same site and organization entities.
const ORGANIZATION_JSONLD = {
  '@context': 'https://schema.org',
  '@type': 'Organization',
  '@id': 'https://www.emiliaprotocol.ai/#organization',
  name: 'EMILIA',
  legalName: ENTITY.legalName,
  alternateName: ['EMILIA', 'Emilia Protocol', 'emiliaprotocol.ai'],
  url: 'https://www.emiliaprotocol.ai',
  logo: {
    '@type': 'ImageObject',
    url: 'https://www.emiliaprotocol.ai/logo.png',
    width: 512,
    height: 512,
  },
  email: ENTITY.email,
  description:
    'EMILIA maintains the open source EMILIA Protocol and Gate, which check each exact action against the company’s own rules before it runs. '
    + 'It also runs the EMILIA Clearinghouse, where a company signs its own orders and bank details so anyone can check them.',
  foundingDate: '2026-06-03',
  sameAs: [
    'https://github.com/emiliaprotocol',
    'https://www.npmjs.com/package/@emilia-protocol/mcp-server',
    'https://www.npmjs.com/package/@emilia-protocol/sdk',
    'https://www.npmjs.com/package/@emilia-protocol/verify',
    'https://www.npmjs.com/package/@emilia-protocol/require-receipt',
    'https://www.npmjs.com/package/@emilia-protocol/langchain',
    'https://pypi.org/project/emilia-verify/',
  ],
};

const WEBSITE_JSONLD = {
  '@context': 'https://schema.org',
  '@type': 'WebSite',
  '@id': 'https://www.emiliaprotocol.ai/#website',
  name: 'EMILIA Protocol',
  alternateName: ['EMILIA', 'emiliaprotocol.ai'],
  url: 'https://www.emiliaprotocol.ai',
  publisher: { '@id': 'https://www.emiliaprotocol.ai/#organization' },
};

// Reading headers() forces dynamic rendering per request.
// Next.js detects the x-nonce header and automatically applies it
// as the nonce attribute on every inline <script> it generates
// (flight data chunks, bootstrap scripts, etc.) — satisfying the
// nonce-based CSP set by middleware.js without unsafe-inline.
export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const nonce = (await headers()).get('x-nonce') ?? '';

  // Reference nonce so the lint pass keeps the headers() call (its true
  // purpose is forcing dynamic rendering for CSP nonce injection).
  void nonce;

  return (
    <html lang="en">
      <head>
        <link rel="alternate" href="/llms-full.txt" type="text/plain" title="Full EMILIA reference" />
        <link rel="alternate" href="/llms.txt" type="text/plain" title="EMILIA LLM context index" />
        <link
          rel="alternate"
          href="/.well-known/emilia-context.json"
          type="application/json"
          title="EMILIA machine-readable context"
        />
        <script
          type="application/ld+json"
          suppressHydrationWarning
          // Site-wide Organization schema — see ORGANIZATION_JSONLD const.
          dangerouslySetInnerHTML={{ __html: JSON.stringify(ORGANIZATION_JSONLD) }}
          nonce={nonce}
        />
        <script
          type="application/ld+json"
          suppressHydrationWarning
          // Site-wide WebSite schema linked to the Organization entity.
          dangerouslySetInnerHTML={{ __html: JSON.stringify(WEBSITE_JSONLD) }}
          nonce={nonce}
        />
      </head>
      <body style={{ margin: 0, padding: 0, background: 'var(--cl-paper)', color: 'var(--cl-ink)', fontFamily: 'var(--cl-text)', overflowX: 'hidden' }}>
        <a className="ep-skip-link" href="#main-content">Skip to main content</a>
        <EuAiActBanner />
        <div id="main-content" tabIndex={-1}>{children}</div>
      </body>
    </html>
  );
}
