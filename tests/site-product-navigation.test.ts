// SPDX-License-Identifier: Apache-2.0
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CLEARINGHOUSE_LINKS, isClearinghouse } from '../components/clearing/pages.js';

const ROOT = resolve(import.meta.dirname, '..');
const read = (path: string): string => readFileSync(resolve(ROOT, path), 'utf8');

describe('public product naming and navigation contract', () => {
  it('keeps the site EMILIA Protocol, with the clearinghouse as its first tab', () => {
    const navigation = read('components/SiteNav.tsx');
    for (const [href, label] of [
      ['/clearinghouse', 'Clearinghouse'],
      ['/products', 'Products'],
      ['/use-cases', 'Solutions'],
      ['/protocol', 'Protocol'],
      ['/proof', 'Proof'],
      ['/docs', 'Developers'],
      ['/pricing', 'Pricing'],
      ['/contact', 'Contact'],
      ['/check', 'Check an order'],
    ]) {
      expect(navigation).toContain(`[\'${href}\', \'${label}\']`);
    }
    expect(navigation).toContain('<Seal address="emiliaprotocol.ai" size={28} />');
    expect(navigation).toContain('<span>EMILIA Protocol</span>');
    expect(navigation).toContain('label.toLowerCase() === activeKey');
    for (const promotedExperiment of ['/signal', '/grace', '/model-to-matter']) {
      expect(navigation).not.toContain(`['${promotedExperiment}',`);
    }
  });

  it('gives the clearinghouse a bar of its own on its own pages', () => {
    const navigation = read('components/SiteNav.tsx');
    expect(navigation).toContain('<nav aria-label="Clearinghouse" className="ep-product-bar"');
    expect(CLEARINGHOUSE_LINKS).toEqual([
      ['/check', 'Check an order'],
      ['/fake-orders', 'Known fakes'],
      ['/clearinghouse/how-it-works', 'How it works'],
      ['/clearinghouse/ai-agents', 'For AI agents'],
      ['/clearinghouse/pricing', 'Pricing'],
      ['/docs/clearinghouse', 'Developers'],
    ]);
    for (const path of ['/clearinghouse', '/clearinghouse/pricing', '/check', '/join', '/desk', '/order', '/c/northwind.example', '/docs/clearinghouse']) {
      expect(isClearinghouse(path), path).toBe(true);
    }
    for (const path of ['/', '/company', '/contact', '/cloud', '/docs', '/pricing', '/gate', '/checkout']) {
      expect(isClearinghouse(path), path).toBe(false);
    }
  });

  it('keeps every other product page reachable from the footer', () => {
    const navigation = read('components/SiteNav.tsx');
    const footer = read('components/SiteFooter.tsx');
    for (const href of [
      '/clearinghouse', '/workforce', '/gate', '/pricing', '/products', '/authority-brain', '/host', '/product/accountable-signoff',
      '/assurance', '/use-cases', '/protocol', '/docs', '/proof', '/governance', '/about', '/partners', '/security',
      '/legal/privacy', '/legal/terms',
    ]) {
      expect(footer, href).toContain(`[\'${href}\', `);
    }
    for (const group of ['Clearinghouse', 'Products', 'Solutions', 'Developers', 'Protocol', 'Company']) {
      expect(footer).toContain(`title: '${group}'`);
    }
    for (const key of ['workforce', 'authority-brain', 'approver', 'assurance']) expect(navigation).toContain(`'${key}'`);
    expect(read('app/product/accountable-signoff/page.tsx')).toContain('activePage="approver"');
  });

  it('makes the self-service protection path discoverable and gives it an activation handoff', () => {
    const sitemap = read('app/sitemap.ts');
    const builder = read('app/protect/ProtectionBuilder.tsx');
    const activationCli = read('packages/gate/bin/ep-protect.mts');
    const gatePackage = JSON.parse(read('packages/gate/package.json')) as { version: string };

    expect(read('app/products/page.tsx')).toContain('ProductStoryHub');
    expect(sitemap).toContain("{ path: '/protect'");
    expect(sitemap).toContain("{ path: '/products'");
    expect(builder).toContain('ep-protect activate');
    expect(builder).toContain("import gatePackage from '../../packages/gate/package.json'");
    expect(builder).toContain('@emilia-protocol/gate@{gatePackage.version}');
    expect(gatePackage.version).toBe('0.30.3');
    expect(builder).not.toContain('@emilia-protocol/gate@0.23.17');
    expect(builder).toContain('customer-owned-mcp-gateway');
    expect(activationCli).toContain('activateProtectionPlan');
    expect(activationCli).toContain('signProtectionActivation');
  });

  it('keeps stable entry points for the renamed products', () => {
    expect(read('app/signal/page.tsx')).toContain('EMILIA Signal');
    expect(read('app/model-to-matter/layout.tsx')).toContain("canonical: '/model-to-matter'");
    const redirects = read('next.config.js');
    expect(redirects).toContain("source: '/m2m', destination: '/model-to-matter'");
    expect(redirects).toContain("source: '/amelia-i', destination: '/signal'");
  });

  it('retires legacy insurance PDFs into the honest insurance boundary page', () => {
    const redirects = read('next.config.js');
    expect(redirects).toContain("source: '/briefs/emilia-insurance-onepager.pdf', destination: '/insurance'");
    expect(redirects).toContain("source: '/briefs/emilia-underwriter-brief.pdf', destination: '/insurance'");
  });

  it('sends the addresses of old page copies to the maintained pages', () => {
    const redirects = read('next.config.js');
    for (const [page, destination] of [['landing', '/'], ['operators', '/operators'], ['apply', '/apply']]) {
      expect(redirects).toContain(`source: '/${page}.html', destination: '${destination}', permanent: true`);
      // A file in public/ would be a second version of the page.
      expect(existsSync(resolve(ROOT, `public/${page}.html`)), page).toBe(false);
    }
  });

  it('does not expose the retired Amelia I or Amelia Grip names in buyer-facing source', () => {
    const buyerFacing = [
      'app/HomePageClient.tsx',
      'app/health/program-integrity/page.tsx',
      'app/health/program-integrity/_components/ProgramIntegrityGate.tsx',
      'app/pilot/page.tsx',
      'app/pilot/layout.tsx',
      'app/pricing/page.tsx',
      'app/clearinghouse/pricing/page.tsx',
      'components/home/EmiliaHome.tsx',
      'app/clearinghouse/pricing/page.tsx',
      'components/home/EmiliaHome.tsx',
      'components/home/ClearinghouseHome.tsx',
      'lib/commercial-offer.ts',
    ].map(read).join('\n');
    expect(buyerFacing).not.toMatch(/Amelia I|Amelia Grip/);
    expect(buyerFacing).toContain('EMILIA Signal');
  });
});
