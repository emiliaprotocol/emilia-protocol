// SPDX-License-Identifier: Apache-2.0
/**
 * Who runs a company's DNS, told by the names of its name servers, so the join
 * page can say where to add the line. Also runs in a browser.
 */
export const DNS_HOSTS = [
  { id: 'godaddy', name: 'GoDaddy' },
  { id: 'cloudflare', name: 'Cloudflare' },
  { id: 'namecheap', name: 'Namecheap' },
  { id: 'squarespace', name: 'Squarespace' },
  { id: 'route53', name: 'Amazon Route 53' },
  { id: 'azure', name: 'Microsoft Azure' },
  { id: 'google-cloud', name: 'Google Cloud DNS' },
  { id: 'wix', name: 'Wix' },
  { id: 'shopify', name: 'Shopify' },
  { id: 'ionos', name: 'IONOS' },
  { id: 'hostinger', name: 'Hostinger' },
  { id: 'bluehost', name: 'Bluehost' },
  { id: 'dreamhost', name: 'DreamHost' },
  { id: 'networksolutions', name: 'Network Solutions' },
  { id: 'porkbun', name: 'Porkbun' },
  { id: 'gandi', name: 'Gandi' },
  { id: 'ovh', name: 'OVHcloud' },
  { id: 'digitalocean', name: 'DigitalOcean' },
  { id: 'vercel', name: 'Vercel' },
  { id: 'netlify', name: 'Netlify' },
  { id: 'wordpress', name: 'WordPress.com' },
] as const;
export type DnsHostId = (typeof DNS_HOSTS)[number]['id'];
export interface DnsHost { id: DnsHostId; name: string }

// Whole labels at the end of a name server's name. nsone.net is left out: many use it.
const ENDINGS: [DnsHostId, RegExp][] = ([
  ['godaddy', 'domaincontrol\\.com'],
  ['cloudflare', 'ns\\.cloudflare\\.com'],
  ['namecheap', '(registrar-servers|namecheaphosting)\\.com'],
  ['squarespace', 'squarespacedns\\.com'],
  ['route53', 'awsdns-\\d+\\.(com|net|org|co\\.uk)'],
  ['azure', 'azure-dns\\.(com|net|org|info)'],
  // Domains that moved from Google to Squarespace can still show these.
  ['google-cloud', 'ns-cloud-[a-z]\\d+\\.googledomains\\.com'],
  ['wix', 'wixdns\\.net'],
  ['shopify', 'shopify\\.com'],
  ['ionos', 'ui-dns\\.(com|de|org|biz)'],
  ['hostinger', '(dns-parking|hostinger)\\.com'],
  ['bluehost', 'bluehost\\.com'],
  ['dreamhost', 'dreamhost\\.com'],
  ['networksolutions', 'worldnic\\.com'],
  ['porkbun', 'porkbun\\.com'],
  ['gandi', 'gandi\\.net'],
  ['ovh', 'ovh\\.(net|ca)'],
  ['digitalocean', 'digitalocean\\.com'],
  ['vercel', 'vercel-dns\\.com'],
  ['netlify', 'netlify\\.com'],
  ['wordpress', 'wordpress\\.com'],
] as const).map(([id, ending]) => [id, new RegExp(`(^|\\.)${ending}$`)]);

export function dnsHost(nameServers: string[]): DnsHost | null {
  for (const server of nameServers) {
    const name = server.toLowerCase().replace(/\.$/, '');
    const found = ENDINGS.find(([, ending]) => ending.test(name));
    if (found) return { ...DNS_HOSTS.find((host) => host.id === found[0])! };
  }
  return null;
}
