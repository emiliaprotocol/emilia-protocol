import type { MetadataRoute } from 'next';
import { REPRESENTATIVE_CORPUS } from '../packages/fire-drill/corpus.js';
import { NOTICES, PUBLISHED_FAKES } from '../lib/clearing/published-fakes.js';

// Auto-generated XML sitemap. Next.js's app/sitemap.ts convention serves
// this file at /sitemap.xml automatically. Regenerated on each request
// (cheap — no I/O), so adding a new page only requires updating this list.
//
// The groups below are editorial only. The emitted sitemap contains canonical
// URLs and omits synthetic last-modified dates, priorities, and change-frequency
// hints that are not backed by per-page source data.

const BASE = 'https://www.emiliaprotocol.ai';

export default function sitemap(): MetadataRoute.Sitemap {
  // Top-level marketing surfaces — highest crawl priority.
  const marketing = [
    { path: '/',                      priority: 1.0, changeFrequency: 'weekly' },
    // The clearinghouse. /desk is a signed-in page and stays out.
    { path: '/clearinghouse',         priority: 0.99, changeFrequency: 'weekly' },
    { path: '/check',                 priority: 0.99, changeFrequency: 'weekly' },
    { path: '/join',                  priority: 0.99, changeFrequency: 'weekly' },
    { path: '/clearinghouse/how-it-works',          priority: 0.95, changeFrequency: 'monthly' },
    { path: '/clearinghouse/ai-agents',         priority: 0.95, changeFrequency: 'monthly' },
    { path: '/docs/clearinghouse',    priority: 0.9,  changeFrequency: 'monthly' },
    { path: '/clearinghouse/pricing', priority: 0.9,  changeFrequency: 'monthly' },
    { path: '/gate/story',            priority: 0.7,  changeFrequency: 'monthly' },
    { path: '/workforce',              priority: 0.99, changeFrequency: 'weekly' },
    { path: '/adopt',                 priority: 0.99, changeFrequency: 'weekly' },
    { path: '/signal',                priority: 0.98, changeFrequency: 'weekly' },
    { path: '/gate',                  priority: 0.98, changeFrequency: 'weekly' },
    { path: '/host',                  priority: 0.95, changeFrequency: 'weekly' },
    { path: '/products',              priority: 0.98, changeFrequency: 'weekly' },
    { path: '/gate/consequence-coverage', priority: 0.85, changeFrequency: 'weekly' },
    { path: '/gate/control-plane',    priority: 0.85, changeFrequency: 'weekly' },
    { path: '/gate/live',             priority: 0.85, changeFrequency: 'weekly' },
    { path: '/diligence',             priority: 0.98, changeFrequency: 'weekly' },
    { path: '/protect',               priority: 0.98, changeFrequency: 'weekly' },
    { path: '/assurance',             priority: 0.92, changeFrequency: 'weekly' },
    { path: '/model-to-matter',       priority: 0.9, changeFrequency: 'monthly' },
    { path: '/scan',                  priority: 0.95, changeFrequency: 'weekly' },
    { path: '/agent-guard',           priority: 0.85, changeFrequency: 'monthly' },
    { path: '/fire-drill',            priority: 0.95, changeFrequency: 'weekly' },
    { path: '/fire-drill/cf-1',       priority: 0.9,  changeFrequency: 'monthly' },
    { path: '/fire-drill/rr-1',       priority: 0.85, changeFrequency: 'monthly' },
    { path: '/fire-drill/gallery',    priority: 0.8,  changeFrequency: 'weekly' },
    { path: '/fire-drill/report',     priority: 0.85, changeFrequency: 'weekly' },
    { path: '/pricing',               priority: 0.9, changeFrequency: 'monthly' },
    // Canonical four-document presentation surface. The two local document
    // routes sit directly behind /protocol; the other two point to Datatracker.
    { path: '/protocol',              priority: 0.95, changeFrequency: 'weekly' },
    { path: '/spec',                  priority: 0.9, changeFrequency: 'monthly' },
    { path: '/evidence-chain',        priority: 0.9, changeFrequency: 'monthly' },
    { path: '/observatory',           priority: 0.95, changeFrequency: 'weekly' },
    { path: '/standards/research',    priority: 0.85, changeFrequency: 'monthly' },
    { path: '/standards',             priority: 0.85, changeFrequency: 'monthly' },
    { path: '/proof',                 priority: 0.95, changeFrequency: 'weekly' },
    { path: '/conformance',           priority: 0.9, changeFrequency: 'monthly' },
    { path: '/caid',                  priority: 0.9, changeFrequency: 'monthly' },
    { path: '/verify',                priority: 0.9, changeFrequency: 'monthly' },
    { path: '/verify-live',           priority: 0.85, changeFrequency: 'weekly' },
    { path: '/spec/trust-receipt',    priority: 0.85, changeFrequency: 'monthly' },
    { path: '/govguard',              priority: 0.85, changeFrequency: 'monthly' },
    { path: '/health/program-integrity', priority: 0.9, changeFrequency: 'weekly' },
    { path: '/finguard',              priority: 0.85, changeFrequency: 'monthly' },
    { path: '/private-equity',        priority: 0.9, changeFrequency: 'monthly' },
    { path: '/cyber-authority',       priority: 0.9, changeFrequency: 'monthly' },
    { path: '/blog/ai-defenders-need-action-authority', priority: 0.8, changeFrequency: 'monthly' },
    { path: '/grace',                 priority: 0.85, changeFrequency: 'monthly' },
    { path: '/grace/flex-passport',   priority: 0.85, changeFrequency: 'monthly' },
    { path: '/grace/live',            priority: 0.8, changeFrequency: 'weekly' },
    { path: '/insurance',             priority: 0.9, changeFrequency: 'monthly' },
    { path: '/quorum',                priority: 0.9, changeFrequency: 'monthly' },
    { path: '/mcp',                   priority: 0.9, changeFrequency: 'monthly' },
    { path: '/labs/google-cloud-reliance', priority: 0.85, changeFrequency: 'monthly' },
    { path: '/for-ai-companies',      priority: 0.9, changeFrequency: 'monthly' },
    { path: '/sovereignty',           priority: 0.9, changeFrequency: 'monthly' },
    { path: '/quickstart',            priority: 0.85, changeFrequency: 'monthly' },
    { path: '/authority-brain',       priority: 0.9, changeFrequency: 'monthly' },
    { path: '/pilot',                 priority: 0.85, changeFrequency: 'monthly' },
    { path: '/pilot/sandbox',         priority: 0.8, changeFrequency: 'monthly' },
    { path: '/auditors',              priority: 0.85, changeFrequency: 'monthly' },
    { path: '/guides/require-receipt', priority: 0.85, changeFrequency: 'monthly' },
    { path: '/ai-agent-audit-trail',  priority: 0.9,  changeFrequency: 'monthly' },
    { path: '/ai-agent-approvals',    priority: 0.9,  changeFrequency: 'monthly' },
    { path: '/pre-execution-accountability', priority: 0.9, changeFrequency: 'monthly' },
    { path: '/why-agents-fail',       priority: 0.85, changeFrequency: 'monthly' },
    { path: '/proof-vs-measurement',  priority: 0.85, changeFrequency: 'monthly' },
    { path: '/use-cases',             priority: 0.9, changeFrequency: 'monthly' },
    { path: '/financial',             priority: 0.85, changeFrequency: 'monthly' },
    { path: '/government',            priority: 0.85, changeFrequency: 'monthly' },
    { path: '/use-cases/government',  priority: 0.85, changeFrequency: 'monthly' },
    { path: '/use-cases/financial',   priority: 0.85, changeFrequency: 'monthly' },
    { path: '/use-cases/enterprise',  priority: 0.85, changeFrequency: 'monthly' },
    { path: '/use-cases/ai-agent',    priority: 0.9,  changeFrequency: 'monthly' },
    // Regulatory deadline landing — Annex III deferred to Dec 2, 2027 (Digital Omnibus); keep crawl priority high.
    // Bump back to 0.7 after enforcement passes (the page stays evergreen as
    // an EU AI Act compliance reference, but loses time-bound urgency).
    { path: '/eu-ai-act',             priority: 0.95, changeFrequency: 'weekly' },
  ];

  // Comparison pages — high-conversion procurement queries ("EP vs X").
  const comparison = [
    { path: '/why-emilia',               priority: 0.85, changeFrequency: 'monthly' },
    { path: '/compare',                  priority: 0.75, changeFrequency: 'monthly' },
    { path: '/compare/landscape',        priority: 0.85, changeFrequency: 'monthly' },
    { path: '/compare/oauth',            priority: 0.8,  changeFrequency: 'monthly' },
    { path: '/compare/mcp-auth-alone',   priority: 0.85, changeFrequency: 'monthly' },
    { path: '/compare/audit-logs',       priority: 0.8,  changeFrequency: 'monthly' },
    { path: '/compare/fraud-detection',  priority: 0.8,  changeFrequency: 'monthly' },
    { path: '/compare/permit-io',        priority: 0.8,  changeFrequency: 'monthly' },
    { path: '/compare/human-in-the-loop', priority: 0.8, changeFrequency: 'monthly' },
    { path: '/compare/humanlayer',        priority: 0.8, changeFrequency: 'monthly' },
  ];

  // Top-of-funnel blog posts — educational content for keyword breadth.
  const blog = [
    { path: '/blog',                                              priority: 0.7,  changeFrequency: 'weekly' },
    { path: '/blog/the-two-person-rule-for-ai-agents',            priority: 0.8,  changeFrequency: 'monthly' },
    { path: '/blog/mcp-authorization-best-practices',             priority: 0.75, changeFrequency: 'monthly' },
    { path: '/blog/what-is-pre-action-authorization',             priority: 0.75, changeFrequency: 'monthly' },
    { path: '/blog/how-formal-verification-works-for-protocols',  priority: 0.7,  changeFrequency: 'monthly' },
    { path: '/blog/ai-voice-cloning-fraud-defense',               priority: 0.75, changeFrequency: 'monthly' },
    { path: '/blog/credentials-are-not-action-authorization',      priority: 0.75, changeFrequency: 'monthly' },
  ];

  // Long-form essays — agent-accountability arguments.
  const essays = [
    { path: '/essays',                               priority: 0.75, changeFrequency: 'monthly' },
    { path: '/essays/the-model-is-the-crumple-zone',  priority: 0.8,  changeFrequency: 'monthly' },
    { path: '/essays/why-authorization-is-not-proof', priority: 0.8,  changeFrequency: 'monthly' },
  ];

  // Product detail pages — packaged offerings.
  const product = [
    { path: '/product/government-pack',       priority: 0.8, changeFrequency: 'monthly' },
    { path: '/product/financial-pack',        priority: 0.8, changeFrequency: 'monthly' },
    { path: '/product/agent-governance-pack', priority: 0.8, changeFrequency: 'monthly' },
    { path: '/product/enterprise',            priority: 0.75, changeFrequency: 'monthly' },
    { path: '/product/cloud',                 priority: 0.75, changeFrequency: 'monthly' },
    { path: '/product/accountable-signoff',   priority: 0.75, changeFrequency: 'monthly' },
  ];

  // Functional / dynamic surfaces — present but lower SEO priority.
  const functional = [
    { path: '/arena',       priority: 0.7, changeFrequency: 'weekly' },
    { path: '/demo',        priority: 0.9, changeFrequency: 'weekly' },
    { path: '/action-escrow', priority: 0.8, changeFrequency: 'monthly' },
    { path: '/try/receipt-required', priority: 0.8, changeFrequency: 'monthly' },
    { path: '/try/multi-party', priority: 0.8, changeFrequency: 'monthly' },
    { path: '/signup',      priority: 0.85, changeFrequency: 'monthly' },
    { path: '/break-the-ceremony', priority: 0.8, changeFrequency: 'weekly' },
    { path: '/playground',  priority: 0.6, changeFrequency: 'weekly' },
    { path: '/network',     priority: 0.75, changeFrequency: 'weekly' },
    { path: '/explorer',    priority: 0.6, changeFrequency: 'daily' },
    { path: '/eye',         priority: 0.7, changeFrequency: 'monthly' },
    { path: '/trust-desk',  priority: 0.9, changeFrequency: 'weekly' },
    { path: '/governance',  priority: 0.7, changeFrequency: 'monthly' },
  ];

  // Static legal / org pages.
  //
  // Excluded from the sitemap (with rationale):
  //   /investors  — page is `noindex`; listing it in the sitemap is a
  //                 contradictory crawl signal that ends up in GSC's
  //                 "Excluded by noindex tag" bucket. The noindex stays.
  //   /cloud      — this URL renders the gated EMILIA Gate Cloud dashboard
  //                 (sidebar + signed-in chrome), not a marketing surface.
  //                 The marketing page is /product/cloud. Keeping /cloud
  //                 in the sitemap leads Google to a thin, gated UI and
  //                 hurts "Crawled - currently not indexed" counts.
  const corporate = [
    { path: '/about',      priority: 0.7, changeFrequency: 'monthly' },
    { path: '/changelog',  priority: 0.6, changeFrequency: 'weekly' },
    { path: '/security',   priority: 0.85, changeFrequency: 'monthly' },
    { path: '/contact',    priority: 0.4, changeFrequency: 'yearly' },
    { path: '/partners',   priority: 0.5, changeFrequency: 'monthly' },
    { path: '/badge',      priority: 0.5, changeFrequency: 'monthly' },
    { path: '/docs',       priority: 0.7, changeFrequency: 'weekly' },
    { path: '/rfp',        priority: 0.7, changeFrequency: 'monthly' },
    { path: '/appeal',     priority: 0.3, changeFrequency: 'yearly' },
  ];

  // Legal documents — referenced by every procurement intake form.
  const legal = [
    { path: '/legal',                  priority: 0.5, changeFrequency: 'monthly' },
    { path: '/legal/privacy',          priority: 0.6, changeFrequency: 'monthly' },
    { path: '/legal/terms',            priority: 0.6, changeFrequency: 'monthly' },
    { path: '/legal/acceptable-use',   priority: 0.5, changeFrequency: 'monthly' },
    { path: '/legal/sub-processors',   priority: 0.5, changeFrequency: 'monthly' },
  ];

  // Per-server Agent Action Firewall result pages (backlink + discovery surface).
  const scans = REPRESENTATIVE_CORPUS.map((c) => ({
    path: `/fire-drill/scan/${c.slug}` as string, priority: 0.7, changeFrequency: 'monthly' as const,
  }));

  // Registry index only. The per-server registry detail pages are noindexed
  // template pages and are deliberately excluded from the sitemap.
  const registry = [
    { path: '/fire-drill/registry', priority: 0.8, changeFrequency: 'weekly' as const },
  ];

  // The fake order addresses organizations have published: the list, one page per
  // fake and one per organization.
  const fakeOrders = ['', ...PUBLISHED_FAKES.map((f) => `/${f.address}`), ...NOTICES.map((n) => `/${n.real}`)].map((rest) => ({
    path: `/fake-orders${rest}` as string, priority: 0.8, changeFrequency: 'monthly' as const,
  }));

  const allEntries = [...marketing, ...comparison, ...blog, ...essays, ...product, ...functional, ...corporate, ...legal, ...scans, ...registry, ...fakeOrders];

  return allEntries.map((entry) => ({
    url: `${BASE}${(entry as any).path}`,
  })) as MetadataRoute.Sitemap;
}
