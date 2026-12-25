// SPDX-License-Identifier: Apache-2.0
/** What a company shows on its own pages, and what the check and join pages learn about a web address. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { keyRecord, newCompanyKey } from '../lib/exchange/commitment.js';
import { addressSince } from '../lib/clearing/address-age.js';
import { badgeSvg, nameLines } from '../lib/clearing/badge.js';
import { DNS_HOSTS, dnsHost } from '../lib/clearing/dns-host.js';

const dns = new Map<string, string[] | string>();
vi.mock('node:dns/promises', async (original) => ({ ...await original<object>(), Resolver: class {
  async resolveTxt(host: string) {
    const found = dns.get(host) ?? 'ENOTFOUND';
    if (typeof found === 'string') throw Object.assign(new Error(found), { code: found });
    return found.map((line) => [line]);
  }
} }));
const fetched = vi.fn();
// Stands in for the database: this company joined with whatever key the test shows. What it really asks is in clearing-postgres.
vi.mock('../lib/write-guard.js', () => ({ getGuardedClient: () => ({ rpc: async (_name: string, args: { p_keys: string[] }) => ({ data: args.p_keys.length > 0, error: null }) }) }));
const bootstraps = vi.fn(); // IANA's list of which registry to ask for each ending.
const BOOTSTRAP = 'https://data.iana.org/rdap/dns.json';
const list = { status: 200, ok: true, json: async () => ({ services: [[['com', 'edu', 'de'], ['http://plain.example/', 'https://rdap.registry.example/v1']]] }) };
vi.mock('../lib/sso/pinned-fetch.js', () => ({ safePinnedFetch: (url: URL, init: object) => (url.href === BOOTSTRAP ? bootstraps(url.href, init) : fetched(url.href, init)) }));
const limited: string[] = [];
vi.mock('../lib/rate-limit.js', async (original) => ({ ...await original<object>(), checkRateLimit: async (_key: string, category: string) => { limited.push(category); return { allowed: true, remaining: 1, reset: 60 }; } }));
const { GET } = await import('../app/badge/[domain]/route.js');
const badge = (domain: string, query = '') => GET(new Request(`https://ep.test/badge/${domain}${query}`) as never, { params: Promise.resolve({ domain }) });

afterEach(() => { dns.clear(); fetched.mockReset(); });

describe('the badge', () => {
  it("is on only while the company's DNS shows a key", async () => {
    const { key } = await newCompanyKey();
    dns.set('_emilia.northwind.example', [keyRecord('northwind.example', { key }).value]);
    const on = await badge('WWW.northwind.example');
    const picture = await on.text();
    expect(picture).toContain('Check an order from');
    expect(picture).toContain('>northwind.example</text>');
    expect(picture).toContain('If it clears, it’s ours');
    expect(Object.fromEntries(on.headers)).toMatchObject({
      'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': 'public, max-age=300, s-maxage=300',
      'cross-origin-resource-policy': 'cross-origin', 'x-content-type-options': 'nosniff', 'content-security-policy': expect.stringContaining("default-src 'none'"),
    });
    expect(await (await badge('northwind.example', '?tone=dark')).text()).not.toBe(picture);

    dns.delete('_emilia.northwind.example');
    const off = await (await badge('northwind.example')).text();
    expect(off).toContain('Not active');
    expect(off).not.toContain('If it clears');
  });

  it('says neither on nor off when DNS gives no answer, and is not there for what is no web address', async () => {
    dns.set('_emilia.arden.example', 'ESERVFAIL');
    const picture = await (await badge('arden.example')).text();
    expect(picture).toContain('Check this company');
    expect(picture).not.toContain('Not active');
    expect((await badge('<script>')).status).toBe(404);
  });

  it('holds text from the web address only, and never hides a part of it', () => {
    expect(badgeSvg('a<b>&".example', 'live')).not.toContain('<b>');
    expect(nameLines('northwind.example')).toEqual(['northwind.example']);
    const long = 'northwind-industrial-supply-orders.example';
    expect(nameLines(long).join('')).toBe(long);
    expect(Math.max(...nameLines(long).map((line) => line.length))).toBeLessThanOrEqual(26);
    expect(nameLines('a'.repeat(50)).join('')).toBe('a'.repeat(50));
    const longest = `${'purchasing.'.repeat(8)}arden.example`;
    expect(nameLines(longest).join('')).toMatch(/^\u2026.*\.arden\.example$/);
  });
});

describe('who runs the DNS', () => {
  it.each([
    ['ns01.domaincontrol.com.', 'godaddy'], ['ada.ns.cloudflare.com', 'cloudflare'], ['dns1.registrar-servers.com', 'namecheap'], ['ns-12.awsdns-01.co.uk', 'route53'],
    ['ns1-01.azure-dns.info', 'azure'], ['ns-cloud-a1.googledomains.com', 'google-cloud'], ['dns1.squarespacedns.com', 'squarespace'], ['curitiba.ns.porkbun.com', 'porkbun'],
    ['ns1.dns-parking.com', 'hostinger'], ['ns55.worldnic.com', 'networksolutions'], ['ns1.ui-dns.biz', 'ionos'],
  ])('%s is %s', (server, id) => {
    expect(dnsHost([server])).toEqual(DNS_HOSTS.find((host) => host.id === id));
  });

  it('does not guess from a part of a name', () => {
    expect(dnsHost(['dns1.p08.nsone.net', 'ns1.notdomaincontrol.com', 'domaincontrol.com.evil.example'])).toBeNull();
  });
});

describe('how old a web address is', () => {
  const answer = (status: number, body: unknown = {}, location: string | null = null) => ({ status, ok: status === 200, header: () => location, text: async () => JSON.stringify(body) });
  bootstraps.mockResolvedValue(list);
  const registered = { ldhName: 'ACME-AGE.COM', events: [{ eventAction: 'last changed', eventDate: '2024-01-01T00:00:00Z' }, { eventAction: 'registration', eventDate: '1999-03-02T10:00:00Z' }] };

  it('asks the registry that IANA names, follows it to this very name, once a day', async () => {
    fetched.mockResolvedValueOnce(answer(302, {}, 'https://rdap.registry.example/domain/acme-age.com')).mockResolvedValueOnce(answer(200, registered));
    expect(await addressSince('acme-age.com')).toBe('1999-03-02T10:00:00.000Z');
    expect(await addressSince('acme-age.com')).toBe('1999-03-02T10:00:00.000Z');
    expect(fetched.mock.calls.map(([url]) => url)).toEqual(['https://rdap.registry.example/v1/domain/acme-age.com', 'https://rdap.registry.example/domain/acme-age.com']);
    expect(await addressSince('no-registry.zz')).toBeNull();
    expect(bootstraps).toHaveBeenCalledTimes(1);
  });

  it('does not lend the date of a parent to a name under it', async () => {
    fetched.mockResolvedValueOnce(answer(200, registered));
    expect(await addressSince('orders.acme-age.com')).toBeNull();
    expect(fetched).toHaveBeenCalledTimes(1);
  });

  it('is quietly unknown when there is no date, no answer or a redirect that is not https', async () => {
    fetched.mockResolvedValueOnce(answer(200, { ldhName: 'school-age.edu', events: [] }));
    expect(await addressSince('school-age.edu')).toBeNull();
    fetched.mockResolvedValueOnce(answer(301, {}, 'http://10.0.0.1/'));
    expect(await addressSince('plain-age.com')).toBeNull();
    fetched.mockRejectedValueOnce(new Error('down'));
    expect(await addressSince('down-age.com')).toBeNull();
    fetched.mockResolvedValue(answer(404));
    expect(await addressSince('two-labels.de')).toBeNull();
    expect(fetched).toHaveBeenCalledTimes(4);
  });

  it("keeps yesterday's list when a new one cannot be had", async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 2 * 86_400_000);
    bootstraps.mockRejectedValue(new Error('down'));
    fetched.mockResolvedValue(answer(200, { ...registered, ldhName: 'later-age.com' }));
    expect(await addressSince('later-age.com')).toBe('1999-03-02T10:00:00.000Z');
    expect(bootstraps).toHaveBeenCalledTimes(2);
    vi.useRealTimers();
  });
});

describe('the middleware around the clearinghouse', () => {
  it('limits a HEAD on the badge as it does a GET, and lets the check page ask public DNS', async () => {
    const { middleware } = await import('../middleware.js');
    const { NextRequest } = await import('next/server');
    for (const method of ['GET', 'HEAD']) {
      limited.length = 0;
      await middleware(new NextRequest('https://ep.test/badge/acme.com', { method }) as never);
      expect(limited).toEqual(['public_badge']);
    }
    vi.stubEnv('NEXT_PUBLIC_CLEARING_DNS_JSON', 'http://127.0.0.1:5999/dns-query');
    const csp = async () => (await middleware(new NextRequest('https://ep.test/clearing') as never)).headers.get('content-security-policy');
    vi.stubEnv('NODE_ENV', 'development');
    expect(await csp()).toContain('https://cloudflare-dns.com https://dns.google http://127.0.0.1:5999;');
    vi.stubEnv('NODE_ENV', 'production');
    expect(await csp()).toContain('https://cloudflare-dns.com https://dns.google;');
    vi.unstubAllEnvs();
  });
});
