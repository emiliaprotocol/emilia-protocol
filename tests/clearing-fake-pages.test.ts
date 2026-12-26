// SPDX-License-Identifier: Apache-2.0
import { DOMParser } from '@xmldom/xmldom';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import sitemap from '../app/sitemap.js';
import OnePage, { dynamicParams, generateMetadata, generateStaticParams } from '../app/fake-orders/[address]/page.js';
import IndexPage from '../app/fake-orders/page.js';
import { inWords, typedAddress } from '../app/fake-orders/words.js';
import { NOTICES, PUBLISHED_FAKES } from '../lib/clearing/published-fakes.js';

// The menu, the footer and the drawn seal need a browser and a router; these tests read the page's own words and links.
vi.mock('@/components/SiteNav', () => ({ default: () => null }));
vi.mock('@/components/SiteFooter', () => ({ default: () => null }));
vi.mock('@/components/home/Masthead', () => ({ default: ({ children }: { children: ReactNode }) => children }));

const documentFor = (html: string) => new DOMParser().parseFromString(html, 'text/html');
const words = (html: string) => (documentFor(html).documentElement?.textContent ?? '').replace(/\s+/g, ' ');
const hrefs = (html: string) => Array.from(documentFor(html).getElementsByTagName('a'), (a) => a.getAttribute('href') ?? '');
const index = () => renderToStaticMarkup(createElement(IndexPage));
const page = async (address: string) => renderToStaticMarkup(await OnePage({ params: Promise.resolve({ address }) }));
const fakeHosts = new Set(PUBLISHED_FAKES.map(({ address }) => address));
/** No link may lead to a fake site: every link is to our own pages or to a notice. */
const linksOnlySafely = (html: string) => {
  const sources = new Set(NOTICES.map((notice) => notice.source));
  for (const href of hrefs(html)) expect(href.startsWith('/') || sources.has(href), href).toBe(true);
};

describe('the list of published fakes', () => {
  it('shows the counts from the data and every organization', () => {
    const html = index();
    const named = NOTICES.filter((notice) => notice.fakes.length > 0);
    expect(words(html)).toContain(`${PUBLISHED_FAKES.length} fake addresses, published by ${named.length} organizations.`);
    for (const notice of NOTICES) {
      expect(words(html)).toContain(notice.name);
      expect(hrefs(html)).toContain(`/fake-orders/${notice.real}`);
    }
    expect(html.match(/<h1/g)).toHaveLength(1);
    expect(html).toMatch(/<label for="([^"]+)">Web address on the order<\/label>.*<input id="\1"/);
    linksOnlySafely(html);
  });
  it('reads a typed address or email address for the check page', () => {
    expect(typedAddress('  Westernu-EDU.org ')).toBe('westernu-edu.org');
    expect(typedAddress('Buyer@Westernu-edu.org')).toBe('westernu-edu.org');
    expect(typedAddress('A Buyer <buyer@westernu-edu.org>')).toBe('westernu-edu.org');
  });
});

describe('one page', () => {
  it('says a listed address is not the organization, with its source', async () => {
    const html = await page('westernu-edu.org');
    const text = words(html);
    expect(text).toContain('westernu-edu.org is not Western University of Health Sciences');
    expect(text).toContain('Its own address is westernu.edu.');
    expect(text).toContain('Do not ship or pay on an order from this address.');
    expect(text).toContain('Read on 25 December 2026. The notice says it was last updated 23 June 2026.');
    expect(text).toContain('send an order they doubt to point@westernu.edu.');
    expect(hrefs(html)).toContain(NOTICES[0].source);
    expect(hrefs(html)).toContain('/check#westernu.edu');
    expect(hrefs(html)).toContain('/fake-orders/westernu.edu');
    expect(hrefs(html)).toContain('/fake-orders/westernu-edu.com');
    expect(hrefs(html)).not.toContain('/fake-orders/westernu-edu.org');
    linksOnlySafely(html);
  });
  it('never links to a fake site, on any page', async () => {
    for (const { address } of generateStaticParams()) {
      const html = await page(address);
      expect(html.match(/<h1/g), address).toHaveLength(1);
      linksOnlySafely(html);
      for (const href of hrefs(html)) expect(fakeHosts.has(href.replace(/^(https?:)?\/\//, '').split('/')[0]), href).toBe(false);
    }
  });
  it('cites the original notice and uses only EMILIA URLs for breadcrumbs', async () => {
    for (const { address, notice } of PUBLISHED_FAKES) {
      const node = documentFor(await page(address)).getElementsByTagName('script')[0];
      const data = JSON.parse(node.textContent ?? '');
      expect(data.citation).toBe(notice.source);
      expect(data.breadcrumb.itemListElement.map((entry: { item: string }) => entry.item)).toEqual(
        ['', '/' + notice.real, '/' + address].map(path => 'https://www.emiliaprotocol.ai/fake-orders' + path),
      );
    }
  });

  it('lists an organization’s fakes on its own page', async () => {
    const html = await page('bath.ac.uk');
    expect(words(html)).toContain('Fake order addresses used in the name of University of Bath');
    for (const fake of ['bathac.co.uk', 'bathac-edu.co.uk', 'bathac-procurement.co.uk']) expect(hrefs(html)).toContain(`/fake-orders/${fake}`);
    expect(hrefs(html)).toContain('/check#bath.ac.uk');
    expect(hrefs(html)).toContain('/join#bath.ac.uk');
  });
  it('says so when a notice names no fake', async () => {
    const text = words(await page('du.edu'));
    expect(text).toContain('Its notice names no fake address. It says how to check an order.');
    expect(text).toContain('procurement@du.edu');
  });
  it('has its own title and canonical address', async () => {
    const data = await generateMetadata({ params: Promise.resolve({ address: 'westernu-edu.org' }) });
    expect(data.title).toBe('westernu-edu.org | Purchase order fraud warning from Western University of Health Sciences');
    expect(data.alternates?.canonical).toBe('/fake-orders/westernu-edu.org');
    expect(inWords('2026-12-25')).toBe('25 December 2026');
  });
  it('is built for every fake and real address once, and for nothing else', async () => {
    const built = generateStaticParams().map(({ address }) => address);
    const wanted = [...NOTICES.flatMap((notice) => notice.fakes), ...NOTICES.map((notice) => notice.real)];
    expect([...built].sort()).toEqual([...wanted].sort());
    expect(new Set(built).size).toBe(built.length);
    expect(dynamicParams).toBe(false);
    await expect(page('northwind.example')).rejects.toThrow();
  });
});

it('puts the pages in the sitemap', () => {
  const urls = sitemap().map((entry) => entry.url);
  for (const path of ['/fake-orders', '/fake-orders/westernu-edu.org', '/fake-orders/westernu.edu']) {
    expect(urls).toContain(`https://www.emiliaprotocol.ai${path}`);
  }
});
