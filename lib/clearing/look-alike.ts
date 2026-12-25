// SPDX-License-Identifier: Apache-2.0
/**
 * A web address the way a hurried eye takes it, to point out companies here
 * whose address looks like the one being checked. It is a warning and no more.
 */
const SECOND = new Set(['co', 'com', 'org', 'net', 'ac', 'gov', 'edu']);
// More public endings of two parts, which `SECOND` does not say.
const ENDINGS = new Set(['me.uk', 'ltd.uk', 'plc.uk', 'nhs.uk', 'sch.uk', 'or.jp', 'ne.jp', 'go.jp', 'ed.jp', 'lg.jp', 'gr.jp', 'ad.jp', 'or.kr', 'go.kr', 're.kr', 'ne.kr', 'pe.kr',
  'gob.mx', 'gob.ar', 'gob.es', 'gob.cl', 'gob.pe', 'nom.es', 'nom.co', 'govt.nz', 'gen.nz', 'geek.nz', 'school.nz', 'maori.nz', 'iwi.nz', 'id.au', 'asn.au', 'web.za', 'nom.za', 'gouv.fr', 'asso.fr',
  'nic.in', 'firm.in', 'gen.in', 'ind.in', 'res.in', 'in.th', 'or.th', 'go.th', 'mi.th', 'or.id', 'go.id', 'web.id', 'my.id', 'biz.id', 'sch.id', 'desa.id', 'gub.uy', 'idv.tw', 'idv.hk', 'gc.ca',
  'art.br', 'blog.br', 'eco.br', 'emp.br', 'ind.br', 'jus.br', 'leg.br', 'log.br', 'med.br', 'nom.br', 'srv.br', 'tur.br', 'biz.tr', 'gen.tr', 'web.tr', 'bel.tr', 'k12.tr', 'info.pl', 'biz.pl', 'waw.pl', 'sklep.pl',
  'or.at', 'gv.at', 'co.hu', 'info.hu', 'nome.pt', 'store.ro', 'firm.ro', 'ltd.cy', 'biz.cy', 'law.za', 'per.sg', 'name.my', 'name.vn', 'info.vn', 'biz.vn', 'ngo.ph', 'club.tw', 'game.tw', 'ebiz.tw', 'or.ke', 'go.ke', 'ne.ke', 'sc.ke',
  'or.tz', 'go.tz', 'or.ug', 'go.ug', 'sch.ng', 'biz.pk', 'web.pk', 'sch.sa', 'med.sa', 'sch.ae', 'muni.il', 'k12.il', 'tur.ar', 'int.ar', 'kiev.ua', 'kyiv.ua', 'lviv.ua', 'od.ua', 'odessa.ua', 'dp.ua', 'kh.ua', 'kharkov.ua', 'zp.ua', 'in.ua',
  'ab.ca', 'bc.ca', 'mb.ca', 'nb.ca', 'nl.ca', 'ns.ca', 'nt.ca', 'nu.ca', 'on.ca', 'pe.ca', 'qc.ca', 'sk.ca', 'yk.ca',
  'bj.cn', 'sh.cn', 'tj.cn', 'cq.cn', 'gd.cn', 'zj.cn', 'js.cn', 'sd.cn', 'fj.cn', 'sc.cn', 'hb.cn', 'hn.cn', 'tokyo.jp', 'osaka.jp', 'kyoto.jp', 'seoul.kr', 'busan.kr']);
/**
 * Names that give out names below them to anybody: private registries, hosts of
 * websites and shops. Whoever is found there has nothing of the name above.
 */
const SHARED = new Set(['br.com', 'cn.com', 'co.com', 'de.com', 'eu.com', 'gr.com', 'jpn.com', 'mex.com', 'ru.com', 'sa.com', 'uk.com', 'us.com', 'za.com', 'gb.net', 'hu.net', 'in.net', 'jp.net', 'ru.net', 'se.net', 'uk.net',
  'us.org', 'ae.org', 'eu.org', 'us.kg', 'pp.ua', 'biz.ua', 'is-a.dev',
  'github.io', 'gitlab.io', 'githubpreview.dev', 'vercel.app', 'now.sh', 'netlify.app', 'pages.dev', 'workers.dev', 'r2.dev', 'trycloudflare.com', 'web.app', 'firebaseapp.com', 'appspot.com', 'run.app', 'withgoogle.com',
  'cloudfunctions.net', 'herokuapp.com', 'azurewebsites.net', 'azurestaticapps.net', 'cloudapp.net', 'windows.net', 'amazonaws.com', 'cloudfront.net', 'amplifyapp.com', 'awsapprunner.com', 'elasticbeanstalk.com',
  'onrender.com', 'fly.dev', 'railway.app', 'deno.dev', 'replit.app', 'replit.dev', 'repl.co', 'glitch.me', 'surge.sh', 'ngrok.io', 'ngrok.app', 'ngrok-free.app', 'ngrok.dev', 'digitaloceanspaces.com', 'ondigitalocean.app', 'supabase.co', 'lovable.app', 'bolt.host',
  'blogspot.com', 'wordpress.com', 'tumblr.com', 'wixsite.com', 'wixstudio.com', 'wixstudio.io', 'weebly.com', 'squarespace.com', 'webflow.io', 'framer.app', 'framer.website', 'framer.ai', 'notion.site', 'carrd.co', 'strikingly.com', 'mystrikingly.com', 'jimdosite.com', 'jimdofree.com',
  'webnode.page', 'webnode.com', 'yolasite.com', 'site123.me', 'godaddysites.com', 'hostingersite.com', '000webhostapp.com', 'infinityfreeapp.com', 'bubbleapps.io', 'softr.app', 'typedream.app', 'canva.site', 'durable.co', 'mailchimpsites.com', 'hubspotpagebuilder.com', 'hs-sites.com',
  'myshopify.com', 'square.site', 'mybigcommerce.com', 'ecwid.com', 'company.site', 'bigcartel.com', 'storenvy.com', 'gumroad.com', 'substack.com', 'medium.com', 'sharepoint.com', 'onmicrosoft.com', 'zendesk.com', 'atlassian.net',
  'duckdns.org', 'no-ip.org', 'no-ip.com', 'ddns.net', 'hopto.org', 'zapto.org', 'sytes.net', 'dyndns.org', 'dynu.net', 'freeddns.org', 'mooo.com', 'servehttp.com', 'synology.me', 'myqnapcloud.com', 'dpdns.org', 'qzz.io', 'cloudns.cc', 'cloudns.org', 'my-router.de', 'dnsalias.com', 'homeip.net', 'gotdns.com', 'selfip.com', 'is-a-geek.com']);
const WORDS = ['orders', 'order', 'purchasing', 'procurement', 'purchase', 'payments', 'payment', 'pay', 'billing', 'invoices', 'invoice', 'accounts', 'supply',
  'suppliers', 'supplier', 'vendors', 'vendor', 'group', 'inc', 'corp', 'llc', 'ltd', 'company', 'official', 'portal', 'secure', 'co', 'supplyco', 'supplies',
  // What a company does is not its name: arden-industrial.com, ardenparts.com.
  'parts', 'logistics', 'industries', 'industrial', 'solutions', 'services', 'service', 'systems', 'technologies', 'technology', 'tech', 'holdings', 'international',
  'medical', 'health', 'energy', 'trading', 'trade', 'products', 'manufacturing', 'mfg', 'labs', 'lab', 'materials', 'equipment', 'tools', 'electric', 'construction',
  'partners', 'capital', 'bank', 'foundation', 'hospital', 'america'];

const endsInTwo = (labels: string[]): boolean => labels.length > 2 && ((labels.at(-1)!.length === 2 && SECOND.has(labels.at(-2)!)) || ENDINGS.has(labels.slice(-2).join('.')));

/** The name a company registered, and its main label: `orders.acme.co.uk` is `acme.co.uk` and `acme`. */
export function registrableName(domain: string): { registrable: string; label: string } {
  const labels = domain.split('.');
  const two = endsInTwo(labels);
  const kept = labels.slice(two ? -3 : -2);
  return { registrable: kept.join('.'), label: kept[0] };
}
/** The shared name above this one, as `us.com` for `harvard.us.com`, or null. */
export function sharedEnding(domain: string): string | null {
  const { registrable } = registrableName(domain);
  return registrable !== domain && SHARED.has(registrable) ? registrable : null;
}
const likeness = (text: string) => text.replaceAll('rn', 'm').replaceAll('vv', 'w').replaceAll('0', 'o').replace(/[1i]/g, 'l').replaceAll('5', 's');
const SHORT = 'co'; // Too many names just end in these two letters, so it only counts after a hyphen.
const DROPPED = WORDS.filter((word) => word !== SHORT).map(likeness).sort((a, b) => b.length - a.length);
// These too are left out, but only where they stand alone between hyphens: many
// names begin or end with their letters (compass, virus).
const ALONE = new Set([...WORDS, ...['edu', 'university', 'college', 'school', 'office', 'finance', 'treasury', 'sales', 'us', 'usa', 'global', 'intl', 'online',
  'shop', 'store', 'app', 'com', 'net', 'org', 'hq', 'my', 'the']].map(likeness));
// A label of the address that says nothing about whose it is.
const GENERIC = new Set([...ALONE, ...['www', 'mail', 'eu'].map(likeness)]);
// Cyrillic and Greek letters that pass for Latin ones.
const TWINS: Readonly<Record<string, string>> = Object.freeze({
  а: 'a', в: 'b', е: 'e', ё: 'e', к: 'k', м: 'm', н: 'h', о: 'o', р: 'p', с: 'c', т: 't', у: 'y', х: 'x', ѕ: 's', і: 'i', ї: 'i', ј: 'j', ԁ: 'd', һ: 'h', ԛ: 'q', ԝ: 'w', ӏ: 'l',
  α: 'a', β: 'b', ε: 'e', η: 'n', ι: 'i', κ: 'k', ν: 'v', ο: 'o', ρ: 'p', τ: 't', υ: 'u', χ: 'x', γ: 'y', ω: 'w',
});
/** The letters an `xn--` label stands for (RFC 3492). Written out, since this file also runs in a browser. */
function unicode(label: string): string {
  const coded = label.slice(4);
  const cut = coded.lastIndexOf('-');
  const out = [...coded.slice(0, Math.max(cut, 0))];
  let [n, i, bias] = [128, 0, 72];
  for (let at = cut + 1; at < coded.length;) {
    const before = i;
    for (let weight = 1, k = 36; ; k += 36) {
      const code = coded.charCodeAt(at++);
      const digit = code >= 97 && code <= 122 ? code - 97 : code >= 48 && code <= 57 ? code - 22 : 36;
      if (digit >= 36) return label; // Not a label anyone can read.
      i += digit * weight;
      const least = Math.min(Math.max(k - bias, 1), 26);
      if (digit < least) break;
      weight *= 36 - least;
    }
    let delta = Math.floor((i - before) / (before === 0 ? 700 : 2));
    delta += Math.floor(delta / (out.length + 1));
    let k = 0;
    for (; delta > 455; k += 36) delta = Math.floor(delta / 35);
    bias = k + Math.floor((36 * delta) / (delta + 38));
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    if (n > 0x10ffff) return label;
    out.splice(i++, 0, String.fromCodePoint(n));
  }
  return out.join('');
}
/** xn--pple-43d is read as the eye would read it, with every mark taken off. */
const plain = (label: string): string => (label.startsWith('xn--') ? [...unicode(label).normalize('NFKD').replace(/\p{M}/gu, '')].map((c) => TWINS[c] ?? c).join('') : label);

function withoutWords(text: string): string {
  // harvardedu.org: the ending of a real school's address, written into the name.
  if (text.length >= 8 && text.endsWith('edu')) return withoutWords(text.slice(0, -3));
  const word = DROPPED.find((each) => text.length - each.length >= 3 && (text.startsWith(each) || text.endsWith(each)));
  return word ? withoutWords(text.startsWith(word) ? text.slice(word.length) : text.slice(0, -word.length)) : text;
}
const tokensOf = (label: string): string[] => {
  const tokens = likeness(plain(label)).split('-').filter(Boolean);
  const named = tokens.filter((token) => !ALONE.has(token));
  return tokens.length > 1 && named.length ? named : tokens;
};
/**
 * One or two readings. Digits at the end are dropped (`acme2`), and also read as
 * the letters they can pass for (`paypa1`, `c0stc0`). Two addresses look alike
 * when any reading of one is a reading of the other.
 */
function readings(label: string): string[] {
  const raw = plain(label).split('-').filter(Boolean).join('-');
  const joined = (text: string) => tokensOf(text).join('');
  const short = raw.replace(/\d+$/, '');
  return [...new Set([short || raw, raw].map((text) => withoutWords(joined(text))).filter(Boolean))];
}
/** The labels left of the public ending: `harvard` and `us` in harvard.us.com. */
const labelsOf = (domain: string): string[] => {
  const labels = domain.split('.');
  return labels.slice(0, endsInTwo(labels) ? -2 : -1);
};
/** As registrableName, but harvard.us.com has a name of its own: us.com gives names to anybody, and nobody is called "us". */
export function ownName(domain: string): { registrable: string; label: string } {
  const found = registrableName(domain);
  const labels = domain.split('.');
  return labels.length > 2 && (sharedEnding(domain) || (found.registrable !== domain && GENERIC.has(likeness(found.label)))) ? { registrable: labels.slice(-3).join('.'), label: labels.at(-3)! } : found;
}
export const skeletons = (domain: string): string[] => readings(ownName(domain).label);

const oneOut = (text: string): { form: string; at: number }[] => [...text].map((_letter, at) => ({ form: text.slice(0, at) + text.slice(at + 1), at }));
const swaps = (text: string): string[] => [...text.slice(1)].map((letter, at) => text.slice(0, at) + letter + text[at] + text.slice(at + 2));
const LEAST = 5; // Shorter names are one letter from too many others.
const INSIDE = 6; // A name shorter than this is found inside too many others.
const PIECE = 4; // Between hyphens it stands by itself, so a shorter one counts.
/** What a member is found by: its own name, and the forms with one letter left out. */
export function kept(domain: string): { skeletons: string[]; near: string[] } {
  const own = skeletons(domain);
  const near = own.filter((text) => text.length >= LEAST).flatMap((text) => oneOut(text).flatMap(({ form, at }) => [form, `${at}:${form}`]));
  return { skeletons: own, near: [...new Set(near)] };
}
/**
 * What to ask the members' names with, for every label left of the public ending
 * (acme.com-orders.net, acme.shop-orders.net). `exact`: a member's very name, as
 * a label or a whole piece between hyphens. `any`: a name that stands inside
 * one, has a letter more or less, or two swapped. `near`: one letter changed or
 * one more.
 */
export function asked(domain: string): { exact: string[]; any: string[]; near: string[] } {
  const exact = new Set(skeletons(domain));
  const [any, near] = [new Set<string>(), new Set<string>()];
  for (const label of labelsOf(domain)) {
    const own = readings(label).filter((text) => !GENERIC.has(text));
    const pieces = likeness(plain(label)).split('-').filter((piece) => piece.length >= PIECE && !GENERIC.has(piece));
    for (const text of [...own.filter((each) => each.length >= 3), ...pieces]) exact.add(text);
    const whole = likeness(plain(label)).replaceAll('-', '').slice(0, 63);
    for (const text of [...own, whole]) {
      for (let from = 0; from + INSIDE <= text.length; from += 1) {
        for (let to = from + INSIDE; to <= text.length; to += 1) any.add(text.slice(from, to));
      }
    }
    for (const text of own.filter((each) => each.length >= LEAST)) {
      near.add(text);
      for (const { form, at } of oneOut(text)) {
        near.add(`${at}:${form}`);
        if (form.length >= LEAST) any.add(form).add(likeness(form));
      }
      // Putting letters back can make an "rn" again, which a member's name has as "m".
      for (const swapped of swaps(text)) any.add(swapped).add(likeness(swapped));
    }
  }
  for (const generic of GENERIC) any.delete(generic);
  return { exact: [...exact], any: [...any], near: [...near] };
}
