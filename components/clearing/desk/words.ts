// SPDX-License-Identifier: Apache-2.0
// The words and small rules behind joining and the desk. Nothing here needs a browser.
import { supplierTerms } from '@/app/order/own-company';
import { normalizeDomain, recordHost } from '@/lib/standing/domain-name';

export const SITE = 'https://www.emiliaprotocol.ai';
export const PROMISE = 'If it’s really from us, it clears. If it doesn’t clear, don’t act on it.';
export const SUPPORT = 'team@emiliaprotocol.ai';
export const ORDERS_RULE = 'emilia-orders=all';
export const TOO_MANY_LINES = 'Your web domain has more EMILIA lines than we read. Delete those you do not know.';
export const LIES = 'The note does not match what was signed. Take it back unless you know it.';
export const NOTHING_IN = 'Until you put your orders in, people who check see “We can’t tell”.';
export const NO_ZIP = 'Without a ZIP the answer is “Not sure yet”, because a thief could send it elsewhere.';
/** Teaches nobody to follow a link: a thief would send the same words with his own. */
export const GO_AND_TYPE = 'Before you act on an order or new bank details from us, go to www.emiliaprotocol.ai/check and type our web address from your own records.';

const PUBLIC_MAIL = new Set(['gmail.com', 'googlemail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'live.com', 'msn.com', 'aol.com', 'icloud.com', 'me.com', 'mac.com', 'proton.me', 'protonmail.com', 'comcast.net', 'gmx.com', 'yandex.com', 'mail.com', 'zoho.com', 'qq.com', '163.com']);

/** The web address in whatever was typed: an address, a link or an email. */
export function cleanAddress(input: string): { company: string } | { why: string } {
  let text = input.trim().toLowerCase().replace(/^mailto:/, '');
  if (/^[^/\s]+@[^/\s]+$/.test(text)) text = text.slice(text.lastIndexOf('@') + 1);
  let host = '';
  if (text && !/\s/.test(text)) {
    try { host = new URL(/^[a-z][a-z0-9+.-]*:\/\//.test(text) ? text : `https://${text}`).hostname; } catch { /* Said below. */ }
  }
  const company = normalizeDomain(host);
  if (!company) return { why: 'Type your web address like acme.com.' };
  if (PUBLIC_MAIL.has(company)) return { why: `${company} is an email service, not your company. Type your company’s own web address.` };
  return { company };
}

const TWO_PART = new Set(['co.uk', 'org.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'co.kr', 'co.in', 'co.za', 'co.il', 'com.br', 'com.mx', 'com.ar', 'com.co', 'com.cn', 'com.hk', 'com.sg', 'com.tw', 'com.tr', 'com.my', 'com.ph', 'com.vn', 'com.pe']);

/** What goes in the name box. Almost every provider adds the web address itself. */
export function recordName(company: string): { short: string; full: string; zone: string } {
  const labels = company.split('.');
  const keep = TWO_PART.has(labels.slice(-2).join('.')) ? 3 : 2;
  const under = labels.slice(0, -keep).join('.');
  return { short: under ? `_emilia.${under}` : '_emilia', full: recordHost(company), zone: labels.slice(-keep).join('.') };
}

export interface DnsHost {
  id: string; name: string; match: RegExp;
  /** The way there, as the provider's own help pages give it. */
  path: (zone: string) => string[];
  /** What the two boxes are called there. */
  nameBox: string; valueBox: string;
  /** The value needs quote marks around it. */
  quoted?: boolean; note?: string;
}
type Extra = Partial<Pick<DnsHost, 'nameBox' | 'valueBox' | 'quoted' | 'note'>>;
const host = (id: string, name: string, match: RegExp, path: DnsHost['path'], extra: Extra = {}): DnsHost => ({ id, name, match, path, nameBox: 'Name', valueBox: 'Value', ...extra });

export const DNS_HOSTS: DnsHost[] = [
  host('godaddy', 'GoDaddy', /godaddy|domaincontrol/, (z) => ['Open Domain Portfolio', `Choose ${z}`, 'DNS', 'Add New Record', 'Set Type to TXT', 'Save']),
  host('cloudflare', 'Cloudflare', /cloudflare/, (z) => [`Choose ${z}`, 'DNS', 'Records', 'Add record', 'Set Type to TXT', 'Save'], { valueBox: 'Content' }),
  host('namecheap', 'Namecheap', /namecheap|registrar-servers/, (z) => ['Open Domain List', `Choose Manage next to ${z}`, 'Advanced DNS', 'Add new record', 'Choose TXT Record', 'Save all changes'], { nameBox: 'Host' }),
  host('squarespace', 'Squarespace', /squarespace/, (z) => ['Open Domains', `Choose ${z}`, 'DNS', 'Custom records', 'Add record', 'Choose TXT'], { valueBox: 'Data' }),
  host('route53', 'Amazon Route 53', /route ?53|awsdns|amazon/, (z) => ['Open Hosted zones', `Choose ${z}`, 'Create record', 'Set Record type to TXT', 'Create records'], { nameBox: 'Record name', quoted: true, note: 'Route 53 wants quote marks around the value. The copy button adds them.' }),
  host('azure', 'Microsoft Azure', /azure/, (z) => ['Open DNS zones', `Choose ${z}`, 'Record sets', 'Add', 'Set Type to TXT']),
  host('google', 'Google Cloud', /google/, (z) => ['Open Cloud DNS', `Choose the zone for ${z}`, 'Add standard', 'Set Resource record type to TXT', 'Create'], { nameBox: 'DNS name', valueBox: 'TXT data' }),
  host('wix', 'Wix', /wix/, (z) => ['Open Domains', `Choose Domain Actions next to ${z}`, 'Manage DNS Records', 'Find TXT', 'Add Record', 'Save'], { nameBox: 'Host Name' }),
  host('shopify', 'Shopify', /shopify/, (z) => ['Open Settings', 'Domains', `Choose ${z}`, 'DNS settings', 'Manage', 'Add custom record', 'TXT', 'Confirm'], { nameBox: 'The name', valueBox: 'The text' }),
  host('ionos', 'IONOS', /ionos|1and1|ui-dns/, (z) => ['Open Domains & SSL', `Choose the gear under Actions next to ${z}`, 'DNS', 'Add Record', 'TXT', 'Save'], { nameBox: 'Host name' }),
  host('hostinger', 'Hostinger', /hostinger|dns-parking/, (z) => ['Open Domains', `Choose Manage next to ${z}`, 'DNS / Nameservers', 'TXT'], { nameBox: 'Name (Host)', valueBox: 'TXT Value' }),
  host('bluehost', 'Bluehost', /bluehost/, (z) => ['Open Domains', `Choose ${z}`, 'DNS', 'Manage Advanced DNS Records', 'Add Record', 'Single record', 'TXT'], { nameBox: 'Refers to', valueBox: 'TXT Value', note: 'In the Refers to box, choose Other Host and type the name.' }),
  host('dreamhost', 'DreamHost', /dreamhost/, (z) => ['Open Manage Websites', `Choose the three dots next to ${z}`, 'DNS Settings', 'Add Record', 'TXT Record', 'Add'], { nameBox: 'Host', valueBox: 'TXT Value' }),
  host('networksolutions', 'Network Solutions', /network ?solutions|worldnic/, (z) => ['Open Domains', `Choose ${z}`, 'Manage', 'DNS', 'Add Record', 'TXT', 'Add'], { nameBox: 'Host', valueBox: 'TXT Value', note: 'The Host box may be behind Other Host.' }),
  host('porkbun', 'Porkbun', /porkbun/, (z) => ['Open Domain Management', `Choose DNS for ${z}`, 'Add Record', 'TXT'], { nameBox: 'Host', valueBox: 'Answer / Value' }),
];
export const ANY_HOST: DnsHost = host('other', 'Another company', /(?!)/, (z) => [`Sign in where you manage ${z}`, 'Open DNS or DNS records', 'Add a record', 'Set its type to TXT', 'Save']);

export const findHost = (found: { id?: string; name?: string } | null | undefined): DnsHost =>
  (found && DNS_HOSTS.find((each) => each.match.test(`${found.id ?? ''} ${found.name ?? ''}`.toLowerCase()))) || ANY_HOST;

export const messageForDomainPerson = (company: string, value: string): string => {
  const { short, full } = recordName(company);
  return `Hi,\n\nCan you add one record to the DNS of ${company}?\n\nType: TXT\nName: ${short}\nValue: ${value}\n\nAfter saving, the full name should read ${full}, with the web address in it once. Please add it next to the records that are there, do not replace any, and leave it in place.\n\nWhy: it lets anyone check that an order or our bank details really come from us, so a fake one in our name gets caught. It is a public key. It gives nobody access to anything, and it changes nothing about our website or email.\n\nThank you`;
};

export const checkPage = (company: string) => `${SITE}/c/${company}`;
export const badgeCode = (company: string) => `<a href="${checkPage(company)}"><img src="${SITE}/badge/${company}" width="240" height="64" alt="Check an order from ${company}"></a>`;
export const notice = (company: string) =>
  `${GO_AND_TYPE}\n\n${supplierTerms(company, 'all')}\n\nDo not pay into an account in our name that does not clear there.`;

export const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
/** Everything but the last four characters. */
export const masked = (account: string) => `•••• ${account.replace(/\s/g, '').slice(-4)}`;
