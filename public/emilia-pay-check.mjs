// SPDX-License-Identifier: Apache-2.0
// Before you pay a supplier: is this really its bank account? Node 20 or newer, nothing to install.
//   import { checkPayee } from './emilia-pay-check.mjs';
// Made from lib/clearing/pay.ts by scripts/build-clearinghouse.mjs. Do not edit.
/* eslint-disable */
// lib/standing/domain-name.ts
var LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
function normalizeDomain(value) {
  if (typeof value !== "string") return null;
  const domain = value.trim().toLowerCase().replace(/\.$/, "").replace(/^www\.(?=[^.]+\.)/, "");
  const labels = domain.split(".");
  if (domain.length < 4 || domain.length > 253 || labels.length < 2 || !labels.every((label) => LABEL.test(label))) return null;
  return /^[0-9]+$/.test(labels.at(-1)) ? null : domain;
}
var recordHost = (domain) => `_emilia.${domain}`;

// lib/clearing/ask.ts
import { Resolver } from "node:dns/promises";
import { readFileSync } from "node:fs";

// lib/clearing/look-alike.ts
var SECOND = /* @__PURE__ */ new Set(["co", "com", "org", "net", "ac", "gov", "edu"]);
var ENDINGS = /* @__PURE__ */ new Set([
  "me.uk",
  "ltd.uk",
  "plc.uk",
  "nhs.uk",
  "sch.uk",
  "or.jp",
  "ne.jp",
  "go.jp",
  "ed.jp",
  "lg.jp",
  "gr.jp",
  "ad.jp",
  "or.kr",
  "go.kr",
  "re.kr",
  "ne.kr",
  "pe.kr",
  "gob.mx",
  "gob.ar",
  "gob.es",
  "gob.cl",
  "gob.pe",
  "nom.es",
  "nom.co",
  "govt.nz",
  "gen.nz",
  "geek.nz",
  "school.nz",
  "maori.nz",
  "iwi.nz",
  "id.au",
  "asn.au",
  "web.za",
  "nom.za",
  "gouv.fr",
  "asso.fr",
  "nic.in",
  "firm.in",
  "gen.in",
  "ind.in",
  "res.in",
  "in.th",
  "or.th",
  "go.th",
  "mi.th",
  "or.id",
  "go.id",
  "web.id",
  "my.id",
  "biz.id",
  "sch.id",
  "desa.id",
  "gub.uy",
  "idv.tw",
  "idv.hk",
  "gc.ca",
  "art.br",
  "blog.br",
  "eco.br",
  "emp.br",
  "ind.br",
  "jus.br",
  "leg.br",
  "log.br",
  "med.br",
  "nom.br",
  "srv.br",
  "tur.br",
  "biz.tr",
  "gen.tr",
  "web.tr",
  "bel.tr",
  "k12.tr",
  "info.pl",
  "biz.pl",
  "waw.pl",
  "sklep.pl",
  "or.at",
  "gv.at",
  "co.hu",
  "info.hu",
  "nome.pt",
  "store.ro",
  "firm.ro",
  "ltd.cy",
  "biz.cy",
  "law.za",
  "per.sg",
  "name.my",
  "name.vn",
  "info.vn",
  "biz.vn",
  "ngo.ph",
  "club.tw",
  "game.tw",
  "ebiz.tw",
  "or.ke",
  "go.ke",
  "ne.ke",
  "sc.ke",
  "or.tz",
  "go.tz",
  "or.ug",
  "go.ug",
  "sch.ng",
  "biz.pk",
  "web.pk",
  "sch.sa",
  "med.sa",
  "sch.ae",
  "muni.il",
  "k12.il",
  "tur.ar",
  "int.ar",
  "kiev.ua",
  "kyiv.ua",
  "lviv.ua",
  "od.ua",
  "odessa.ua",
  "dp.ua",
  "kh.ua",
  "kharkov.ua",
  "zp.ua",
  "in.ua",
  "ab.ca",
  "bc.ca",
  "mb.ca",
  "nb.ca",
  "nl.ca",
  "ns.ca",
  "nt.ca",
  "nu.ca",
  "on.ca",
  "pe.ca",
  "qc.ca",
  "sk.ca",
  "yk.ca",
  "bj.cn",
  "sh.cn",
  "tj.cn",
  "cq.cn",
  "gd.cn",
  "zj.cn",
  "js.cn",
  "sd.cn",
  "fj.cn",
  "sc.cn",
  "hb.cn",
  "hn.cn",
  "tokyo.jp",
  "osaka.jp",
  "kyoto.jp",
  "seoul.kr",
  "busan.kr"
]);
var WORDS = [
  "orders",
  "order",
  "purchasing",
  "procurement",
  "purchase",
  "payments",
  "payment",
  "pay",
  "billing",
  "invoices",
  "invoice",
  "accounts",
  "supply",
  "suppliers",
  "supplier",
  "vendors",
  "vendor",
  "group",
  "inc",
  "corp",
  "llc",
  "ltd",
  "company",
  "official",
  "portal",
  "secure",
  "co",
  "supplyco",
  "supplies",
  // What a company does is not its name: arden-industrial.com, ardenparts.com.
  "parts",
  "logistics",
  "industries",
  "industrial",
  "solutions",
  "services",
  "service",
  "systems",
  "technologies",
  "technology",
  "tech",
  "holdings",
  "international",
  "medical",
  "health",
  "energy",
  "trading",
  "trade",
  "products",
  "manufacturing",
  "mfg",
  "labs",
  "lab",
  "materials",
  "equipment",
  "tools",
  "electric",
  "construction",
  "partners",
  "capital",
  "bank",
  "foundation",
  "hospital",
  "america"
];
var endsInTwo = (labels) => labels.length > 2 && (labels.at(-1).length === 2 && SECOND.has(labels.at(-2)) || ENDINGS.has(labels.slice(-2).join(".")));
function registrableName(domain) {
  const labels = domain.split(".");
  const two = endsInTwo(labels);
  const kept = labels.slice(two ? -3 : -2);
  return { registrable: kept.join("."), label: kept[0] };
}
var likeness = (text) => text.replaceAll("rn", "m").replaceAll("vv", "w").replaceAll("0", "o").replace(/[1i]/g, "l").replaceAll("5", "s");
var SHORT = "co";
var DROPPED = WORDS.filter((word) => word !== SHORT).map(likeness).sort((a, b) => b.length - a.length);
var ALONE = new Set([...WORDS, ...[
  "edu",
  "university",
  "college",
  "school",
  "office",
  "finance",
  "treasury",
  "sales",
  "us",
  "usa",
  "global",
  "intl",
  "online",
  "shop",
  "store",
  "app",
  "com",
  "net",
  "org",
  "hq",
  "my",
  "the"
]].map(likeness));
var GENERIC = /* @__PURE__ */ new Set([...ALONE, ...["www", "mail", "eu"].map(likeness)]);
var TWINS = Object.freeze({
  а: "a",
  в: "b",
  е: "e",
  ё: "e",
  к: "k",
  м: "m",
  н: "h",
  о: "o",
  р: "p",
  с: "c",
  т: "t",
  у: "y",
  х: "x",
  ѕ: "s",
  і: "i",
  ї: "i",
  ј: "j",
  "ԁ": "d",
  һ: "h",
  "ԛ": "q",
  "ԝ": "w",
  "ӏ": "l",
  α: "a",
  β: "b",
  ε: "e",
  η: "n",
  ι: "i",
  κ: "k",
  ν: "v",
  ο: "o",
  ρ: "p",
  τ: "t",
  υ: "u",
  χ: "x",
  γ: "y",
  ω: "w"
});

// lib/clearing/odd-address.ts
var DOOR = /* @__PURE__ */ new Set([
  "order",
  "orders",
  "ordering",
  "purchase",
  "purchases",
  "purchasing",
  "procurement",
  "buying",
  "payment",
  "payments",
  "pay",
  "billing",
  "invoice",
  "invoices",
  "account",
  "accounts",
  "accounting",
  "ap",
  "ar",
  "finance",
  "supplier",
  "suppliers",
  "vendor",
  "vendors",
  "official",
  "secure",
  "portal",
  "edu",
  "gov",
  "com",
  "org",
  "net",
  "usa",
  "inc",
  "corp",
  "llc"
]);
var LONG = [...DOOR].filter((word) => word.length >= 6);
var ENDS = /* @__PURE__ */ new Set(["com", "org", "net", "edu", "gov", "co", "ac"]);
function oddAddress(domain) {
  const labels = domain.split(".");
  if (labels.some((label) => label.startsWith("xn--"))) return { why: "letters" };
  const two = labels.length > 2 && labels.at(-1).length === 2 && ENDS.has(labels.at(-2));
  const [own, before] = [labels.at(two ? -3 : -2), labels.slice(0, two ? -3 : -2)];
  const cut = before.findIndex((label, at) => at > 0 && ENDS.has(label));
  if (cut > 0) return { why: "inside", name: before.slice(cut - 1, cut + 1).join(".") };
  const pieces = own.split("-");
  if (before.length && pieces.length > 1 && ENDS.has(pieces[0])) return { why: "inside", name: `${before.at(-1)}.${pieces[0]}` };
  const word = (pieces.length > 1 ? pieces.find((piece) => DOOR.has(piece)) : void 0) ?? LONG.find((each) => own.length - each.length >= 3 && (own.startsWith(each) || own.endsWith(each))) ?? (own.length >= 8 && own.endsWith("edu") && !labels.slice(-2).includes("edu") ? "edu" : void 0);
  return word ? { why: "word", word } : null;
}
var days = (date, now) => date === null ? 0 : (now - Date.parse(date)) / 864e5;
var VETTED = /* @__PURE__ */ new Set(["edu", "gov", "mil"]);
var vetted = (domain) => VETTED.has(domain.slice(domain.lastIndexOf(".") + 1));
function established({ company, address_since: registered, address_name: name, since }, now) {
  return vetted(company) || name === company && days(registered, now) >= 730 || days(since, now) >= 180;
}
function givenOutBy(company) {
  const { registrable } = registrableName(company);
  return registrable === company || vetted(company) ? null : registrable;
}
var GLUED = [...LONG].sort((a, b) => b.length - a.length);

// lib/exchange/details.ts
var JOB = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/;
var AMOUNT = /^(0|[1-9][0-9]{0,11})(\.[0-9]{1,4})?$/;
var HIDDEN = /[\p{C}\p{Zl}\p{Zp}]/u;
var SHOWN = /[^\s\p{Default_Ignorable_Code_Point}\u2800]/u;
var plain = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
var only = (value, keys) => Object.keys(value).length === keys.length && keys.every((k) => Object.hasOwn(value, k));
var cleanText = (value, max) => typeof value === "string" && value.trim() === value && value.length > 0 && value.length <= max && !HIDDEN.test(value) && SHOWN.test(value);
var isJob = (value) => typeof value === "string" && JOB.test(value);
var isMoney = (value) => plain(value) && only(value, ["amount", "currency"]) && typeof value.amount === "string" && AMOUNT.test(value.amount) && typeof value.currency === "string" && /^[A-Z]{3}$/.test(value.currency);
var isZero = ({ amount }) => /^[0.]+$/.test(amount);
var THREE_DECIMALS = ["BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"];
var readsOneWay = ({ amount, currency }) => !/^[1-9]\d*\.\d{3}$/.test(amount) || THREE_DECIMALS.includes(currency);
var units = (amount) => {
  const [whole, part2 = ""] = amount.split(".");
  return BigInt(whole + part2.padEnd(4, "0"));
};
var within = (sum, limit) => sum.currency === limit.currency && units(sum.amount) <= units(limit.amount);

// lib/clearing/destination.ts
var fields = ["revision", "supplier", "recipient", "street", "unit", "city", "region", "country"];
var line = (s) => cleanText(s, 160) && s === s.normalize("NFC");
function destinationText(company, order) {
  const d = order.destination;
  if (!plain(order) || !only(order, ["kind", "number", "total", "postcode", "destination"]) || order.kind !== "order" || !isJob(order.number) || !isMoney(order.total) || isZero(order.total) || !cleanText(order.postcode, 24) || !line(order.postcode) || !plain(d) || !only(d, fields) || !isJob(d.revision) || !cleanText(d.supplier, 253) || normalizeDomain(d.supplier) !== d.supplier || !line(d.recipient) || !line(d.street) || d.unit !== "" && !line(d.unit) || !line(d.city) || !line(d.region) || !cleanText(d.country, 2) || !/^[A-Z]{2}$/.test(d.country)) {
    throw new Error("Incomplete or invalid destination order");
  }
  return JSON.stringify([
    "emilia-order-destination-v1",
    company,
    order.number,
    d.revision,
    d.supplier,
    order.total.amount,
    order.total.currency,
    d.recipient,
    d.street,
    d.unit,
    d.city,
    d.region,
    order.postcode,
    d.country
  ]);
}

// lib/exchange/commitment.ts
var MAX_LENGTH = 16 * 1024;
var SAYS = Object.freeze({
  "order.place": "We place this order.",
  "order.change": "We change our order {of} to what is written here. If we signed two changes, the newer one counts.",
  "order.cancel": "We cancel our order {of}.",
  "quote.accept": "We accept your quote.",
  "return.request": "We ask to return these goods.",
  "supplier.bank_account.change": "Pay us into this bank account from now on. If we signed a newer one, the newer one counts.",
  "terms.agree": "We agree to the document with this fingerprint."
});
function companyKeys(records) {
  return records.flatMap((record) => {
    const [, key, rest] = /^emilia-key=([A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])(.*)$/.exec(record.trim()) ?? [];
    if (!key) return [];
    const tags = rest.split(";").map((tag) => tag.trim()).filter(Boolean).map((tag) => tag.split("="));
    const found = { key, by: null, max: null, understood: /^\s*(;|$)/.test(rest) && new Set(tags.map(([name]) => name)).size === tags.length };
    for (const [name, value = "", ...more] of tags) {
      const [, amount, currency] = /^([0-9.]+) ?([A-Z]{3})$/.exec(value) ?? [];
      if (more.length === 0 && name === "by" && (value === "people" || value === "agents")) found.by = value;
      else if (more.length === 0 && name === "max" && isMoney({ amount, currency }) && readsOneWay({ amount, currency })) found.max = { amount, currency };
      else found.understood = false;
    }
    return [found];
  });
}
var utf8 = (text) => new TextEncoder().encode(text);
var toBase64url = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
function fromBase64url(text) {
  const bytes = Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
  if (toBase64url(bytes) !== text) throw new Error("not base64url");
  return bytes;
}
var jwk = (key, secret) => ({ kty: "OKP", crv: "Ed25519", x: key, ...secret ? { d: secret } : {} });
var minute = (seconds) => `${new Date(seconds * 1e3).toISOString().slice(0, 16).replace("T", " ")} UTC`;
var WHY = Object.freeze({
  not_readable: "This is not a signed request, or it was changed on the way. Do not act on it.",
  other_company: "The company you typed did not sign this. Do not act on it. Call the company on a number you already have.",
  not_for_you: "This was signed for another company, not for yours. Do not act on it.",
  no_key: "The company does not show any key in its web domain, so nobody can tell whether this is real. Do not act on it. Call the company on a number you already have.",
  not_signed: "This was not signed with a key that the company shows now. It may be false, or the company may have replaced its key. Do not act on it. Call the company on a number you already have.",
  not_allowed: "The company says that this key may not be used for a request like this. Do not act on it. Call the company on a number you already have.",
  from_the_future: "This was signed later than the time on this computer. Check the clock, then try again.",
  over: "This has run out. Do not act on it. If the company still wants it, it has to sign a new one."
});
function parts(signed, most) {
  try {
    const pieces = signed.split(".");
    if (signed.length > most || pieces.length !== 3) return null;
    const [header, payload] = pieces.slice(0, 2).map((piece) => {
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(fromBase64url(piece));
      const value = JSON.parse(text);
      if (!plain(value) || JSON.stringify(value) !== text) throw new Error("written in another way");
      return value;
    });
    return { header, payload, body: pieces.slice(0, 2).join("."), signature: fromBase64url(pieces[2]) };
  } catch {
    return null;
  }
}
async function signedWith(key, { body, signature }) {
  try {
    return await crypto.subtle.verify("Ed25519", await crypto.subtle.importKey("jwk", jwk(key), "Ed25519", false, ["verify"]), signature, utf8(body));
  } catch {
    return false;
  }
}

// lib/clearing/entry.ts
var ENTRY_TYPE = "emilia-entry+jwt";
var TAKE_BACK_TYPE = "emilia-take-back+jwt";
var KINDS = ["order", "account"];
var MAX_DAYS = Object.freeze({ order: 180, account: 400 });
var MAX_ENTRY_LENGTH = 2048;
var CLOCK_SKEW_SECONDS = 300;
var squeeze = (value) => {
  const text = value.normalize("NFKC").toUpperCase().replace(/[\s\p{Pd}._/\\#:,()]/gu, "");
  return /^[A-Z0-9]+$/.test(text) ? text : null;
};
var IBAN = /^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/;
var ibanHolds = (iban) => {
  const digits = `${iban.slice(4)}${iban.slice(0, 4)}`.replace(/[A-Z]/g, (letter) => String(letter.charCodeAt(0) - 55));
  return [...digits].reduce((rest, digit) => (rest * 10 + Number(digit)) % 97, 0) === 1;
};
var accountFacts = (account, bank = "") => {
  const [number, code] = [squeeze(account), bank.trim() ? squeeze(bank) : null];
  if (!number || number.length < 4 || number.length > 34) return { wrong: "account" };
  if (IBAN.test(number)) return ibanHolds(number) ? { kind: "account", account: number, bank: null } : { wrong: "account" };
  if (!code || code.length < 5 || code.length > 12) return { wrong: "bank" };
  return { kind: "account", account: number, bank: code };
};
var utf82 = (text) => new TextEncoder().encode(text);
var sha256 = async (text) => toBase64url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf82(text))));
var isPrint = (value) => typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
var ACCOUNT_ROUNDS = 2e5;
async function slowly(text, salt) {
  const typed = await crypto.subtle.importKey("raw", utf82(text), "PBKDF2", false, ["deriveBits"]);
  return toBase64url(new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: utf82(salt), iterations: ACCOUNT_ROUNDS }, typed, 256)));
}
function entryPrint(company, facts) {
  if (facts.kind === "account") return slowly(JSON.stringify([facts.account, facts.bank]), JSON.stringify(["emilia-entry-v1", company, "account"]));
  if ("destination" in facts) return sha256(destinationText(company, facts));
  return sha256(JSON.stringify(["emilia-entry-v1", company, "order", facts.number, facts.total.amount, facts.total.currency, facts.postcode]));
}
var SAYS2 = Object.freeze({
  order: "We placed the order that has this fingerprint.",
  account: "We take payments in the bank account that has this fingerprint."
});
var words = ({ iss, iat, exp, kind }) => `${iss}, signed ${minute(iat)}. ${SAYS2[kind]} This holds until ${minute(exp)}, unless we take it back before.`;
var isDomain = (value) => typeof value === "string" && normalizeDomain(value) === value;
var isTime = (value) => Number.isSafeInteger(value) && value >= 0 && value < 1e11;
var isKind = (value) => KINDS.includes(value);
function isEntry(p) {
  const { iss, iat, exp, kind, print, agent, says, ...rest } = p;
  return Object.keys(rest).length === 0 && isDomain(iss) && isTime(iat) && isTime(exp) && isKind(kind) && isPrint(print) && exp > iat && exp - iat <= MAX_DAYS[kind] * 86400 && (!Object.hasOwn(p, "agent") || cleanText(agent, 100) && kind === "order") && says === words({ iss, iat, exp, kind });
}
async function opened(signed, type, records) {
  const read2 = typeof signed === "string" ? parts(signed, MAX_ENTRY_LENGTH) : null;
  if (!read2 || JSON.stringify(read2.header) !== JSON.stringify({ alg: "EdDSA", typ: type, kid: read2.header.kid })) return null;
  const lines = companyKeys(records).filter(({ key }) => key === read2.header.kid);
  return { payload: read2.payload, key: read2.header.kid, lines, holds: lines.length > 0 && await signedWith(read2.header.kid, read2) };
}
async function readEntry(signed, { from, facts, records, now = Date.now }) {
  const read2 = await opened(signed, ENTRY_TYPE, records);
  if (!read2 || !isEntry(read2.payload)) return { ok: false, why: "not_readable" };
  const { payload: p, lines, key } = read2;
  if (p.iss !== normalizeDomain(from)) return { ok: false, why: "other_company" };
  if (facts && (p.kind !== facts.kind || p.print !== await entryPrint(p.iss, facts))) return { ok: false, why: "other_facts" };
  if (companyKeys(records).length === 0) return { ok: false, why: "no_key" };
  if (!read2.holds) return { ok: false, why: "not_signed" };
  const allowed = lines.every(({ understood, by, max }) => understood && (!by || by === (p.agent ? "agents" : "people")) && (!max || p.kind === "order" && (!facts || facts.kind === "order" && within(facts.total, max))));
  if (!allowed) return { ok: false, why: "not_allowed" };
  if (p.iat * 1e3 > now() + CLOCK_SKEW_SECONDS * 1e3) return { ok: false, why: "from_the_future" };
  const entry = { company: p.iss, kind: p.kind, print: p.print, agent: p.agent ?? null, signedAt: p.iat * 1e3, holdsUntil: p.exp * 1e3, key, says: p.says };
  return p.exp * 1e3 <= now() ? { ok: false, why: "over", entry } : { ok: true, entry };
}
function saidTakeBack(signed, from) {
  const read2 = typeof signed === "string" ? parts(signed, MAX_ENTRY_LENGTH) : null;
  if (!read2 || read2.header.typ !== TAKE_BACK_TYPE) return null;
  const { iss, iat, kind, print, replaced } = read2.payload;
  return iss === normalizeDomain(from) && isTime(iat) && isKind(kind) && isPrint(print) ? { kind, print, at: iat * 1e3, replaced: replaced === true } : null;
}

// lib/clearing/verdict.ts
var withoutPlace = (facts) => ({ ...facts, postcode: null });
async function printsFor(company, facts) {
  const every = facts.kind === "order" && !("destination" in facts) && facts.postcode ? [facts, withoutPlace(facts)] : [facts];
  return Promise.all(every.map((each) => entryPrint(company, each)));
}
var endsOf = (answer, from, kind, prints) => [...answer.take_backs, ...answer.entries.flatMap(({ taken_back: ended }) => ended ?? [])].flatMap((signed) => saidTakeBack(signed, from) ?? []).filter((end) => end.kind === kind && prints.includes(end.print));
var endedAt = (ends, print) => Math.max(-Infinity, ...ends.flatMap((end) => !end.replaced || end.print === print ? [end.at] : []));
async function decide(answer, facts, now = Date.now, keys = answer.keys) {
  const from = answer.company;
  const ways = [{ facts, addressOpen: facts.kind === "order" && !facts.postcode }];
  if (facts.kind === "order" && !("destination" in facts) && facts.postcode) ways.push({ facts: withoutPlace(facts), addressOpen: true });
  const prints = await printsFor(from, facts);
  const ends = endsOf(answer, from, facts.kind, prints);
  let back = Math.max(-Infinity, ...ends.map(({ at }) => at));
  let ranOut = -Infinity;
  for (const [index, way] of ways.entries()) {
    const ended = endedAt(ends, prints[index]);
    for (const { signed, taken_back: withIt, put_in: putIn, key_since: keySince } of answer.entries) {
      const read2 = await readEntry(signed, { from, facts: way.facts, records: keys, now });
      if (!read2.ok && read2.why !== "over") continue;
      const { entry } = read2;
      const unread = withIt !== null && !saidTakeBack(withIt, from);
      if (unread || ended >= entry.signedAt || ended > -Infinity && entry.agent) {
        back = Math.max(back, entry.signedAt);
        continue;
      }
      if (!read2.ok) {
        ranOut = Math.max(ranOut, entry.holdsUntil);
        continue;
      }
      return { says: "clears", entry, addressOpen: way.addressOpen, putIn: Date.parse(putIn), keySince: keySince === null ? null : Date.parse(keySince) };
    }
  }
  const last = (replaced) => Math.max(-Infinity, ...ends.flatMap((end) => end.replaced === replaced ? [end.at] : []));
  if (back > -Infinity) return { says: "taken_back", at: back, replaced: last(true) > last(false) };
  if (ranOut > -Infinity) return { says: "ran_out", at: ranOut };
  if (keys.length === 0) return { says: "not_here" };
  const firm = facts.kind === "order" ? answer.rule === "all" : answer.has.account;
  return !firm && !answer.has[facts.kind] ? { says: "nothing_in" } : { says: "does_not_clear", firm };
}

// lib/clearing/ask.ts
var SERVER = "https://www.emiliaprotocol.ai";
var BASE = "/api/v1/clearing";
var DAY = 864e5;
var NEW_HERE_DAYS = 14;
var NEW_ADDRESS_DAYS = 90;
var Stop = class extends Error {
};
var Refusal = class extends Stop {
  constructor(message, code, status) {
    super(message);
    this.code = code;
    this.status = status;
  }
  code;
  status;
};
var many = (n, one, more = `${one}s`) => `${n.toLocaleString("en-US")} ${n === 1 ? one : more}`;
var shown = (text) => text.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, " ");
var lastFour = (account) => `ending ${account.slice(-4)}`;
function place(server, careful = false) {
  const given = server ?? process.env.EMILIA_SERVER ?? SERVER;
  let url;
  try {
    url = new URL(given);
  } catch {
    throw new Stop(`${given} is not a web address for a server.`);
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(local && url.protocol === "http:")) throw new Stop("The server address has to start with https://");
  return { server: url.origin, local, careful, behind: 0 };
}
async function dnsLines({ local }, company) {
  const host = recordHost(company);
  if (local && process.env.EMILIA_TEST_DNS) {
    let map;
    try {
      map = JSON.parse(readFileSync(process.env.EMILIA_TEST_DNS, "utf8"));
    } catch {
      throw new Stop("The test DNS file could not be read.");
    }
    return (map[host] ?? []).map((line2) => line2.trim());
  }
  try {
    return (await new Resolver({ timeout: 3e3, tries: 3 }).resolveTxt(host)).map((chunks) => chunks.join("").trim());
  } catch (error) {
    if (["ENOTFOUND", "ENODATA"].includes(error?.code)) return [];
    throw new Stop(`We could not look up ${host} in DNS, so we could not find out. Check your connection and try again.`);
  }
}
var behind = 0;
var waiting = { say: (_text) => {
} };
var sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function send(at, path, init = {}) {
  for (let tries = 1; ; tries += 1) {
    let response;
    try {
      response = await fetch(`${at.server}${BASE}${path}`, {
        method: init.method ?? "GET",
        body: init.body,
        cache: "no-store",
        redirect: "manual",
        signal: AbortSignal.timeout(at.careful ? 1e4 : 6e4),
        headers: await init.headers?.() ?? {}
      });
    } catch {
      throw new Refusal(`We could not reach ${at.server}. Check your connection and try again.`, "unreachable", 0);
    }
    const theirs = Date.parse(response.headers.get("date") ?? "");
    if (Number.isFinite(theirs)) at.behind = behind = Math.abs(theirs - Date.now()) > 3e4 ? theirs - Date.now() : 0;
    if (response.type === "opaqueredirect" || response.status >= 300 && response.status < 400) throw new Refusal(`${at.server} sends us to another address, and we do not follow it. Give the address of the clearinghouse itself.`, "redirected", response.status);
    if (response.status === 429) {
      const wait = Number(response.headers.get("retry-after") ?? 60);
      if (tries < 4 && wait <= 120 && !at.careful) {
        waiting.say(`Too many calls. Waiting ${wait} seconds.`);
        await sleep(wait * 1e3);
        continue;
      }
      throw new Refusal("Too many tries in a short time. Wait a minute and try again.", "too_many_requests", 429);
    }
    const value = await response.json().catch(() => null);
    if (!response.ok) throw new Refusal(shown(String(value?.detail || `The server answered ${response.status}. Try again later.`)), String(value?.type ?? "").split("/").at(-1) || "unknown", response.status);
    if (value === null) throw new Refusal(`${at.server} did not answer the way the clearinghouse does.`, "unknown", response.status);
    return value;
  }
}
var open = (at, path, body) => send(at, path, { method: "POST", body: JSON.stringify(body), headers: async () => ({ "content-type": "application/json" }) });
var day = (ms) => new Date(ms).toISOString().slice(0, 10);
function warningsFor(answer, verdict, company, facts, now, behind2) {
  const list = [];
  const add = (text, onlyNew = false) => list.push({ text, onlyNew });
  const age = (ms) => Math.max(0, Math.floor((now() - ms) / DAY));
  const newer = (ms, days2) => !Number.isFinite(ms) || now() - ms < days2 * DAY;
  const came = (ms, what) => add(`${what} ${since(ms)}.`, Number.isFinite(ms));
  const since = (ms) => Number.isFinite(ms) ? `${many(age(ms), "day")} ago` : "at a time we do not know";
  if (answer.since === null ? verdict.says === "clears" : newer(Date.parse(answer.since), NEW_HERE_DAYS)) came(Date.parse(answer.since ?? ""), `${company} joined the clearinghouse`);
  if (verdict.says === "clears") {
    if (verdict.keySince === null || newer(verdict.keySince, NEW_HERE_DAYS)) came(verdict.keySince ?? NaN, "The key that signed this came in");
    if (facts.kind === "account" && newer(verdict.putIn, NEW_HERE_DAYS)) came(verdict.putIn, "This bank account came in");
    if (facts.kind === "order" && verdict.addressOpen) add(`${company} did not sign where this order goes. Check the delivery address another way.`);
  }
  if (answer.address_since && newer(Date.parse(answer.address_since), NEW_ADDRESS_DAYS)) came(Date.parse(answer.address_since), `The web address ${shown(answer.address_name ?? company)} was registered`);
  if (answer.looks_like?.length && !established(answer, now())) add(`Other web addresses here look like this one: ${shown(answer.looks_like.join(", "))}.`);
  const off = Math.abs(behind2) > DAY ? Math.round(Math.abs(behind2) / DAY) : 0;
  if (off > 0) add(`This computer's clock is ${many(off, "day")} off. Set it, then check again.`);
  const { listed_fake: fake, stands_for: copied } = answer;
  if (fake) add(`${shown(fake.name)} lists ${shown(fake.address)} as a fake used in its name. Its own address is ${shown(fake.real)}. Source: ${shown(fake.source)}`);
  else if (copied && !established(answer, now())) add(`${company} looks like ${shown(copied)}, which is a real address and another one.`);
  const giver = givenOutBy(company);
  if (giver) add(`${company} is a name under ${giver}. Whoever runs ${giver} gives such names out.`);
  const odd = oddAddress(company);
  if (odd?.why === "inside") add(`The address ${odd.name} stands inside ${company}. They are not the same company.`);
  if (odd?.why === "letters") add(`${company} is written with letters that can pass for others.`);
  return list;
}
function inWords(verdict, company, what, answer, holding) {
  const call = "Call them on a number you already have.";
  if (verdict.says === "clears") {
    return [
      holding.length ? `NOT SURE YET. ${company} signed that ${what} is its own, on ${day(verdict.entry.signedAt)}, but look into what is below before you act.` : `CLEARS. ${company} signed that ${what} is its own, on ${day(verdict.entry.signedAt)}.`,
      // Its name for the agent is only what somebody wrote, so it is not repeated here.
      ...verdict.entry.agent ? ["It was placed by an AI agent."] : [],
      `This does not say that ${company} will pay or is honest.`
    ];
  }
  if (verdict.says === "taken_back") return [verdict.replaced ? `DOES NOT CLEAR. ${company} changed ${what} on ${day(verdict.at)}, so this version is out of date. Do not act on it. Ask for the current one.` : `DOES NOT CLEAR. ${company} canceled ${what} and took it back on ${day(verdict.at)}. Do not act on it.`];
  if (verdict.says === "ran_out") return [`DOES NOT CLEAR. ${company} signed ${what}, but that ran out on ${day(verdict.at)}. Ask them to put it in again before you act. ${call}`];
  if (verdict.says === "not_here") return [`DOES NOT CLEAR. ${company} shows no key in its web domain, so nothing can clear in its name. ${call}`];
  if (answer.since === null && !(verdict.says === "does_not_clear" && verdict.firm)) return [`DOES NOT CLEAR. ${company} is not in the clearinghouse, so we cannot tell if this is real. ${call}`];
  if (verdict.says === "nothing_in") return [`DOES NOT CLEAR. ${company} joined but has put in no ${answer.has.order ? "bank accounts" : "orders or none of this kind"}, so we cannot tell if this is real. ${call}`];
  return [
    `DOES NOT CLEAR. ${company} has not signed ${what} with these facts.`,
    !verdict.firm ? `Do not act on it. ${call}` : what.startsWith("order") ? `${company} says that only what it signed counts. Do not act on it.` : `${company} lists its bank accounts here, and this is not one of them. Do not pay into it. ${call}`
  ];
}
async function look(at, company, facts, what, allowNew = false) {
  const answer = await open(at, "/check", { company, kind: facts.kind, prints: await printsFor(company, facts) });
  if (at.careful && Math.abs(at.behind) > 6e5) throw new Stop(`This computer's clock is ${many(Math.round(Math.abs(at.behind) / 6e4), "minute")} off, or ours is. Set it, then check again.`);
  const time = () => Date.now() + (at.careful ? 0 : at.behind);
  if (answer.company !== company || !Array.isArray(answer.entries) || !Array.isArray(answer.keys) || !Array.isArray(answer.take_backs)) throw new Stop("The server did not answer the way we expect. We could not find out. Get the newest version of this file.");
  const records = await dnsLines(at, company);
  const keys = records.filter((line2) => line2.startsWith("emilia-key="));
  const set = (lines) => JSON.stringify([...new Set(lines.map((line2) => line2.trim()))].sort());
  if (set(keys) !== set(answer.keys)) {
    throw new Stop(`UNKNOWN. The key lines that ${company} shows in DNS are not the ones that the server sent. A change can take a while to reach everyone. Try again later. Until it clears, do not act on it.`);
  }
  const rule = records.includes("emilia-orders=all") ? "all" : records.includes("emilia-orders=agents") ? "agents" : null;
  const verdict = await decide({ ...answer, rule }, facts, time, keys);
  const warnings = warningsFor(answer, verdict, company, facts, time, at.behind);
  const holding = warnings.filter(({ onlyNew }) => !(onlyNew && allowNew));
  const words2 = inWords(verdict, company, what, answer, holding);
  const sure = verdict.says === "clears" && holding.length === 0;
  return { answer, verdict, warnings, words: words2, sure };
}

// lib/clearing/pay.ts
var no = (why) => ({ pay: false, says: "unknown", why, look: [] });
var LONGEST = 3e4;
var PLAIN = /^[A-Za-z0-9 -]+$/;
var bare = (code) => code.toUpperCase().replace(/[ -]/g, "");
var SWIFT = /^[A-Z]{4}([A-Z]{2})[A-Z0-9]{2}(?:[A-Z0-9]{3})?$/;
var countryOf = (swift) => SWIFT.exec(bare(swift))?.[1] ?? null;
var goesWith = (swift, iban) => countryOf(swift) === iban.slice(0, 2) && (!/^[A-Z]{4}/.test(iban.slice(4)) || bare(swift).startsWith(iban.slice(4, 8)));
function read(given) {
  const { account, bank } = given ?? {};
  if (typeof account !== "string" || !PLAIN.test(account)) throw new Stop("The account number cannot be read. Write it with letters and digits only.");
  if (bank !== void 0 && (typeof bank !== "string" || !PLAIN.test(bank))) throw new Stop("The routing number, sort code or SWIFT code cannot be read. Write it with letters and digits only.");
  const facts = accountFacts(account, bank);
  if ("wrong" in facts) throw new Stop(facts.wrong === "bank" ? "The routing number, sort code or SWIFT code is missing or cannot be read." : "The account number cannot be read.");
  if (facts.bank === null && bank !== void 0 && !goesWith(bank, facts.account)) throw new Stop("The code beside this IBAN belongs to another bank or country, so it is not plain where the money goes.");
  return facts;
}
async function ask(company, given, options) {
  try {
    const { allowNew, server } = options ?? {};
    const at = place(server ?? SERVER, true);
    const from = normalizeDomain(typeof company === "string" ? company : "");
    if (!from) throw new Stop("Give the supplier's web address, from your own records.");
    const accounts = (Array.isArray(given) ? given : [given]).map(read);
    if (accounts.length === 0) throw new Stop("There is no bank account to check.");
    const found = /* @__PURE__ */ new Set();
    let answer = null;
    for (const each of accounts) {
      const { verdict, sure, words: words2, warnings } = await look(at, from, each, `the bank account ${lastFour(each.account)}`, allowNew === true);
      for (const { text } of warnings) found.add(text);
      answer = { pay: sure, says: verdict.says, why: words2.join(" "), look: [...found] };
      if (!sure) break;
    }
    return answer;
  } catch (error) {
    return no(`${error instanceof Stop ? error.message : "We could not find out."} Do not pay until it clears.`);
  }
}
async function checkPayee(company, given, options) {
  let timer;
  const late = new Promise((resolve) => {
    timer = setTimeout(() => resolve(no("No answer came in time. Do not pay until it clears.")), LONGEST);
  });
  try {
    return await Promise.race([ask(company, given, options), late]);
  } finally {
    clearTimeout(timer);
  }
}
var KNOWN = {
  request: ["beneficiary", "nickname", "payer_entity_type", "sca_exemptible", "transfer_methods", "transfer_reason"],
  beneficiary: ["additional_info", "address", "bank_details", "company_name", "date_of_birth", "entity_type", "first_name", "last_name", "type"],
  more: [
    "business_area",
    "business_phone_number",
    "business_registration_number",
    "external_identifier",
    "legal_rep_first_name_in_chinese",
    "legal_rep_id_number",
    "legal_rep_last_name_in_chinese",
    "legal_rep_mobile_number",
    "personal_email",
    "personal_first_name_in_chinese",
    "personal_id_number",
    "personal_id_type",
    "personal_last_name_in_chinese",
    "personal_mobile_number"
  ],
  address: ["city", "country_code", "postcode", "state", "street_address"],
  bank: [
    "account_currency",
    "account_name",
    "account_name_alias",
    "account_number",
    "account_routing_type1",
    "account_routing_value1",
    "bank_account_category",
    "bank_country_code",
    "bank_name",
    "bank_state",
    "bank_street_address",
    "iban",
    "local_clearing_system",
    "swift_code"
  ]
};
var ROUTING = [["aba", "US", /^\d{9}$/], ["sort_code", "GB", /^\d{6}$/], ["bsb", "AU", /^\d{6}$/]];
function part(value, known) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Stop("This is not a request to add a bank account. Send the whole beneficiary, not only its id.");
  const filled = Object.entries(value).filter(([, each]) => each !== null);
  const other = filled.find(([name]) => !known.includes(name));
  if (other) throw new Stop(`This has "${shown(other[0]).slice(0, 60)}" in it, and this check cannot tell what that does to the money.`);
  return Object.assign(/* @__PURE__ */ Object.create(null), Object.fromEntries(filled));
}
function fromAirwallex(body) {
  const request = part(body, KNOWN.request);
  const to = part(request.beneficiary, KNOWN.beneficiary);
  if (to.additional_info !== void 0) part(to.additional_info, KNOWN.more);
  if (to.address !== void 0) part(to.address, KNOWN.address);
  if (to.type !== void 0 && to.type !== "BANK_ACCOUNT") throw new Stop("This is not a bank account, and only bank accounts can be checked.");
  const bank = part(to.bank_details, KNOWN.bank);
  for (const [name, value] of Object.entries(bank)) if (typeof value !== "string" || !value.trim()) throw new Stop(`"${name}" has to be text, in quotes, and not empty.`);
  const ways = request.transfer_methods;
  if (!Array.isArray(ways) || !ways.length || !ways.every((way) => way === "LOCAL" || way === "SWIFT")) throw new Stop("Say whether this goes as LOCAL or SWIFT, in transfer_methods.");
  const { iban, account_number: number, account_routing_type1: type, account_routing_value1: code, swift_code: swift, bank_country_code: country } = bank;
  if (!country || !/^[A-Z]{2}$/.test(country)) throw new Stop("There is no country in bank_country_code, written like US or GB.");
  if (iban && number) throw new Stop("This has an IBAN and an account number, so it is not plain where the money goes.");
  const account = iban ?? number;
  if (!account) throw new Stop("There is no account number in this.");
  if (swift && countryOf(swift) !== country) throw new Stop("The SWIFT code is not for a bank in the country that this names.");
  const facts = accountFacts(account, code ?? swift);
  if (!("wrong" in facts) && facts.bank === null) {
    if (type || code) throw new Stop("This has a routing code beside an IBAN, so it is not plain where the money goes.");
    if (facts.account.slice(0, 2) !== country) throw new Stop("The IBAN is not from the country that this names.");
    return [{ account, ...swift ? { bank: swift } : {} }];
  }
  if (iban) throw new Stop("The IBAN cannot be read.");
  if (Boolean(type) !== Boolean(code)) throw new Stop("A routing code needs both its type and its value.");
  if (ways.includes("LOCAL") && !code) throw new Stop("There is no routing number or sort code in this.");
  if (ways.includes("SWIFT") && !swift) throw new Stop("There is no SWIFT code in this.");
  if (code && ROUTING.some(([kind, home, form]) => type === kind !== (country === home) || type === kind && !form.test(bare(code)))) throw new Stop("The kind of routing code, the code and the country do not go together.");
  return [.../* @__PURE__ */ new Set([code, swift])].filter((each) => each !== void 0).map((each) => ({ account, bank: each }));
}
async function checkAirwallex(company, body, options) {
  try {
    const sent = JSON.stringify(body);
    const answer = await checkPayee(company, fromAirwallex(JSON.parse(sent)), options);
    return JSON.stringify(body) === sent ? answer : no("The request was changed while we checked it. Do not send it. Check it again.");
  } catch (error) {
    return no(`${error instanceof Stop ? error.message : "This cannot be read."} Do not pay.`);
  }
}
export {
  checkAirwallex,
  checkPayee,
  fromAirwallex
};
