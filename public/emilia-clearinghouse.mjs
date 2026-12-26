#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// The EMILIA Clearinghouse on the command line. Node 20 or newer, nothing to install.
// Made from lib/clearing/tool.ts by scripts/build-clearinghouse.mjs. Do not edit.
/* eslint-disable */
// lib/clearing/tool.ts
import { readFileSync as readFileSync2, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { Writable } from "node:stream";
import { parseArgs } from "node:util";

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
function typedMoney(amount, currency) {
  const money = { amount: amount.trim().replaceAll(",", ""), currency: currency.trim().toUpperCase() };
  return /^(\d{1,3}(,\d{3})+|\d+)(\.\d{1,2})?$/.test(amount.trim()) && isMoney(money) && !isZero(money) ? money : null;
}
var THREE_DECIMALS = ["BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"];
var readsOneWay = ({ amount, currency }) => !/^[1-9]\d*\.\d{3}$/.test(amount) || THREE_DECIMALS.includes(currency);
var units = (amount) => {
  const [whole, part = ""] = amount.split(".");
  return BigInt(whole + part.padEnd(4, "0"));
};
var within = (sum, limit) => sum.currency === limit.currency && units(sum.amount) <= units(limit.amount);

// lib/exchange/commitment.ts
var KEY_PREFIX = "emilia-key=";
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
function keyRecord(domain, { key, by = null, max = null }) {
  return { type: "TXT", host: recordHost(domain), value: `${KEY_PREFIX}${key}${by ? `;by=${by}` : ""}${max ? `;max=${max.amount}${max.currency}` : ""}` };
}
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
async function newCompanyKey() {
  const { privateKey } = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const { x, d } = await crypto.subtle.exportKey("jwk", privateKey);
  return { key: x, secret: d };
}
async function signParts({ key, secret }, type, payload) {
  const text = [{ alg: "EdDSA", typ: type, kid: key }, payload].map((part) => toBase64url(utf8(JSON.stringify(part)))).join(".");
  const signer = await crypto.subtle.importKey("jwk", jwk(key, secret), "Ed25519", false, ["sign"]);
  return `${text}.${toBase64url(new Uint8Array(await crypto.subtle.sign("Ed25519", signer, utf8(text))))}`;
}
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
function parts(signed2, most) {
  try {
    const pieces = signed2.split(".");
    if (signed2.length > most || pieces.length !== 3) return null;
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

// lib/exchange/key-file.ts
var MIN_PASSPHRASE = 12;
var VERSION = "emilia-company-key-v1";
async function lock(passphrase2, salt) {
  const typed2 = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase2.normalize("NFKC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 6e5 }, typed2, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
var cipher = (iv, company, key) => ({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(`${VERSION}
${company}
${key}`) });
async function sealKey({ company, key, secret, notes }, passphrase2) {
  if (passphrase2.length < MIN_PASSPHRASE) throw new Error(`Use at least ${MIN_PASSPHRASE} characters.`);
  const [salt, iv] = [crypto.getRandomValues(new Uint8Array(16)), crypto.getRandomValues(new Uint8Array(12))];
  const sealed = new Uint8Array(await crypto.subtle.encrypt(cipher(iv, company, key), await lock(passphrase2, salt), new TextEncoder().encode(notes ? `${secret}
${notes}` : secret)));
  return `${JSON.stringify({ type: VERSION, note: `Signs requests in the name of ${company}. Keep it like a company stamp.`, company, key, salt: toBase64url(salt), iv: toBase64url(iv), sealed: toBase64url(sealed) }, null, 2)}
`;
}
async function openKey(text, passphrase2) {
  let file;
  try {
    file = JSON.parse(text);
  } catch {
  }
  if (file?.type !== VERSION) throw new Error("This is not a company key file.");
  try {
    const { company, key } = file;
    const [secret, notes] = new TextDecoder().decode(await crypto.subtle.decrypt(cipher(fromBase64url(file.iv), company, key), await lock(passphrase2, fromBase64url(file.salt)), fromBase64url(file.sealed))).split("\n");
    return { company, key, secret, ...notes && { notes } };
  } catch {
    throw new Error("This passphrase does not open that file.");
  }
}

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
var days = (date, now2) => date === null ? 0 : (now2 - Date.parse(date)) / 864e5;
var VETTED = /* @__PURE__ */ new Set(["edu", "gov", "mil"]);
var vetted = (domain) => VETTED.has(domain.slice(domain.lastIndexOf(".") + 1));
function established({ company, address_since: registered, address_name: name, since }, now2) {
  return vetted(company) || name === company && days(registered, now2) >= 730 || days(since, now2) >= 180;
}
function givenOutBy(company) {
  const { registrable } = registrableName(company);
  return registrable === company || vetted(company) ? null : registrable;
}
var GLUED = [...LONG].sort((a, b) => b.length - a.length);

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

// lib/clearing/entry.ts
var ENTRY_TYPE = "emilia-entry+jwt";
var TAKE_BACK_TYPE = "emilia-take-back+jwt";
var REQUEST_TYPE = "emilia-request+jwt";
var SERVICE = "emiliaprotocol.ai";
var KINDS = ["order", "account"];
var MAX_DAYS = Object.freeze({ order: 180, account: 400 });
var MAX_ENTRY_LENGTH = 2048;
var CLOCK_SKEW_SECONDS = 300;
var squeeze = (value) => {
  const text = value.normalize("NFKC").toUpperCase().replace(/[\s\p{Pd}._/\\#:,()]/gu, "");
  return /^[A-Z0-9]+$/.test(text) ? text : null;
};
function orderNumber(value) {
  const text = squeeze(value)?.replace(/^(PO|PURCHASEORDER)(NUMBER|NUM|NO|NR)?(?=\d)/, "");
  if (!text || text.length > 64) return null;
  return /^\d+$/.test(text) ? text.replace(/^0+(?=\d)/, "") : text;
}
function postcode(value) {
  const text = squeeze(value.trim().replace(new RegExp("^(\\d{5})\\p{Pd}\\d{4}$", "u"), "$1"));
  return text && text.length >= 3 && text.length <= 12 ? text : null;
}
var IBAN = /^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/;
var ibanHolds = (iban) => {
  const digits = `${iban.slice(4)}${iban.slice(0, 4)}`.replace(/[A-Z]/g, (letter) => String(letter.charCodeAt(0) - 55));
  return [...digits].reduce((rest, digit) => (rest * 10 + Number(digit)) % 97, 0) === 1;
};
var orderFacts = (number, total, place2 = "") => {
  const [written, where] = [orderNumber(number), place2.trim() ? postcode(place2) : null];
  if (!written) return { wrong: "number" };
  if (!total || !isMoney(total) || isZero(total)) return { wrong: "total" };
  if (place2.trim() && !where) return { wrong: "postcode" };
  const amount = total.amount.includes(".") ? total.amount.replace(/\.?0+$/, "") : total.amount;
  return { kind: "order", number: written, total: { amount, currency: total.currency }, postcode: where };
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
  const typed2 = await crypto.subtle.importKey("raw", utf82(text), "PBKDF2", false, ["deriveBits"]);
  return toBase64url(new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: utf82(salt), iterations: ACCOUNT_ROUNDS }, typed2, 256)));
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
async function signEntry({ company, key, secret }, facts, { days: days2, agent, now: now2 = Date.now }) {
  const iat = Math.floor(now2() / 1e3);
  const base = { iss: company, iat, exp: iat + Math.round(days2 * 86400), kind: facts.kind, print: await entryPrint(company, facts), ...agent ? { agent } : {} };
  const entry = { ...base, says: words(base) };
  if (!isEntry(entry)) throw new Error("This cannot be signed.");
  return signParts({ key, secret }, ENTRY_TYPE, entry);
}
var signTakeBack = async ({ company, key, secret }, kind, print, now2 = Date.now, replaced = false) => signParts({ key, secret }, TAKE_BACK_TYPE, { iss: company, iat: Math.floor(now2() / 1e3), kind, print, ...replaced ? { replaced: true } : {} });
var signRequest = async ({ company, key, secret }, method, path, body = "", now2 = Date.now) => signParts({ key, secret }, REQUEST_TYPE, { iss: company, aud: SERVICE, iat: Math.floor(now2() / 1e3), jti: crypto.randomUUID(), method, path, body: await sha256(body) });
var noteLock = async (secret) => crypto.subtle.deriveKey(
  { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: utf82("emilia-note-v1") },
  await crypto.subtle.importKey("raw", fromBase64url(secret), "HKDF", false, ["deriveKey"]),
  { name: "AES-GCM", length: 256 },
  false,
  ["encrypt", "decrypt"]
);
async function sealNote(secret, print, note) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf82(print) }, await noteLock(secret), utf82(JSON.stringify(note)));
  return `${toBase64url(iv)}.${toBase64url(new Uint8Array(sealed))}`;
}
async function agentNotes(secret, agentKey) {
  const own = await crypto.subtle.importKey("raw", fromBase64url(secret), "HKDF", false, ["deriveBits"]);
  return toBase64url(new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: utf82(`emilia-agent-notes-v1
${agentKey}`) }, own, 256)));
}
async function openAnyNote(secret, entry) {
  return await openNote(secret, entry.print, entry.note) ?? openNote(await agentNotes(secret, entry.key), entry.print, entry.note);
}
async function openNote(secret, print, sealed) {
  try {
    const [iv, text] = sealed.split(".").map(fromBase64url);
    return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: utf82(print) }, await noteLock(secret), text)));
  } catch {
    return null;
  }
}
var isDomain = (value) => typeof value === "string" && normalizeDomain(value) === value;
var isTime = (value) => Number.isSafeInteger(value) && value >= 0 && value < 1e11;
var isKind = (value) => KINDS.includes(value);
function isEntry(p) {
  const { iss, iat, exp, kind, print, agent, says, ...rest } = p;
  return Object.keys(rest).length === 0 && isDomain(iss) && isTime(iat) && isTime(exp) && isKind(kind) && isPrint(print) && exp > iat && exp - iat <= MAX_DAYS[kind] * 86400 && (!Object.hasOwn(p, "agent") || cleanText(agent, 100) && kind === "order") && says === words({ iss, iat, exp, kind });
}
async function opened(signed2, type, records) {
  const read = typeof signed2 === "string" ? parts(signed2, MAX_ENTRY_LENGTH) : null;
  if (!read || JSON.stringify(read.header) !== JSON.stringify({ alg: "EdDSA", typ: type, kid: read.header.kid })) return null;
  const lines = companyKeys(records).filter(({ key }) => key === read.header.kid);
  return { payload: read.payload, key: read.header.kid, lines, holds: lines.length > 0 && await signedWith(read.header.kid, read) };
}
async function readEntry(signed2, { from, facts, records, now: now2 = Date.now }) {
  const read = await opened(signed2, ENTRY_TYPE, records);
  if (!read || !isEntry(read.payload)) return { ok: false, why: "not_readable" };
  const { payload: p, lines, key } = read;
  if (p.iss !== normalizeDomain(from)) return { ok: false, why: "other_company" };
  if (facts && (p.kind !== facts.kind || p.print !== await entryPrint(p.iss, facts))) return { ok: false, why: "other_facts" };
  if (companyKeys(records).length === 0) return { ok: false, why: "no_key" };
  if (!read.holds) return { ok: false, why: "not_signed" };
  const allowed = lines.every(({ understood, by, max }) => understood && (!by || by === (p.agent ? "agents" : "people")) && (!max || p.kind === "order" && (!facts || facts.kind === "order" && within(facts.total, max))));
  if (!allowed) return { ok: false, why: "not_allowed" };
  if (p.iat * 1e3 > now2() + CLOCK_SKEW_SECONDS * 1e3) return { ok: false, why: "from_the_future" };
  const entry = { company: p.iss, kind: p.kind, print: p.print, agent: p.agent ?? null, signedAt: p.iat * 1e3, holdsUntil: p.exp * 1e3, key, says: p.says };
  return p.exp * 1e3 <= now2() ? { ok: false, why: "over", entry } : { ok: true, entry };
}
function saidTakeBack(signed2, from) {
  const read = typeof signed2 === "string" ? parts(signed2, MAX_ENTRY_LENGTH) : null;
  if (!read || read.header.typ !== TAKE_BACK_TYPE) return null;
  const { iss, iat, kind, print, replaced } = read.payload;
  return iss === normalizeDomain(from) && isTime(iat) && isKind(kind) && isPrint(print) ? { kind, print, at: iat * 1e3, replaced: replaced === true } : null;
}

// lib/clearing/verdict.ts
var withoutPlace = (facts) => ({ ...facts, postcode: null });
var placelessPrint = (company, facts) => entryPrint(company, facts.kind === "order" && !("destination" in facts) ? withoutPlace(facts) : facts);
async function printsFor(company, facts) {
  const every = facts.kind === "order" && !("destination" in facts) && facts.postcode ? [facts, withoutPlace(facts)] : [facts];
  return Promise.all(every.map((each) => entryPrint(company, each)));
}
var endsOf = (answer, from, kind, prints) => [...answer.take_backs, ...answer.entries.flatMap(({ taken_back: ended }) => ended ?? [])].flatMap((signed2) => saidTakeBack(signed2, from) ?? []).filter((end) => end.kind === kind && prints.includes(end.print));
var endedAt = (ends, print) => Math.max(-Infinity, ...ends.flatMap((end) => !end.replaced || end.print === print ? [end.at] : []));
async function decide(answer, facts, now2 = Date.now, keys = answer.keys) {
  const from = answer.company;
  const ways = [{ facts, addressOpen: facts.kind === "order" && !facts.postcode }];
  if (facts.kind === "order" && !("destination" in facts) && facts.postcode) ways.push({ facts: withoutPlace(facts), addressOpen: true });
  const prints = await printsFor(from, facts);
  const ends = endsOf(answer, from, facts.kind, prints);
  let back = Math.max(-Infinity, ...ends.map(({ at }) => at));
  let ranOut = -Infinity;
  for (const [index, way] of ways.entries()) {
    const ended = endedAt(ends, prints[index]);
    for (const { signed: signed2, taken_back: withIt, put_in: putIn, key_since: keySince } of answer.entries) {
      const read = await readEntry(signed2, { from, facts: way.facts, records: keys, now: now2 });
      if (!read.ok && read.why !== "over") continue;
      const { entry } = read;
      const unread = withIt !== null && !saidTakeBack(withIt, from);
      if (unread || ended >= entry.signedAt || ended > -Infinity && entry.agent) {
        back = Math.max(back, entry.signedAt);
        continue;
      }
      if (!read.ok) {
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
var clockBehind = () => behind;
var now = () => Date.now() + behind;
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
function warningsFor(answer, verdict, company, facts, now2, behind2) {
  const list2 = [];
  const add = (text, onlyNew = false) => list2.push({ text, onlyNew });
  const age = (ms) => Math.max(0, Math.floor((now2() - ms) / DAY));
  const newer = (ms, days2) => !Number.isFinite(ms) || now2() - ms < days2 * DAY;
  const came = (ms, what) => add(`${what} ${since(ms)}.`, Number.isFinite(ms));
  const since = (ms) => Number.isFinite(ms) ? `${many(age(ms), "day")} ago` : "at a time we do not know";
  if (answer.since === null ? verdict.says === "clears" : newer(Date.parse(answer.since), NEW_HERE_DAYS)) came(Date.parse(answer.since ?? ""), `${company} joined the clearinghouse`);
  if (verdict.says === "clears") {
    if (verdict.keySince === null || newer(verdict.keySince, NEW_HERE_DAYS)) came(verdict.keySince ?? NaN, "The key that signed this came in");
    if (facts.kind === "account" && newer(verdict.putIn, NEW_HERE_DAYS)) came(verdict.putIn, "This bank account came in");
    if (facts.kind === "order" && verdict.addressOpen) add(`${company} did not sign where this order goes. Check the delivery address another way.`);
  }
  if (answer.address_since && newer(Date.parse(answer.address_since), NEW_ADDRESS_DAYS)) came(Date.parse(answer.address_since), `The web address ${shown(answer.address_name ?? company)} was registered`);
  if (answer.looks_like?.length && !established(answer, now2())) add(`Other web addresses here look like this one: ${shown(answer.looks_like.join(", "))}.`);
  const off = Math.abs(behind2) > DAY ? Math.round(Math.abs(behind2) / DAY) : 0;
  if (off > 0) add(`This computer's clock is ${many(off, "day")} off. Set it, then check again.`);
  const { listed_fake: fake, stands_for: copied } = answer;
  if (fake) add(`${shown(fake.name)} lists ${shown(fake.address)} as a fake used in its name. Its own address is ${shown(fake.real)}. Source: ${shown(fake.source)}`);
  else if (copied && !established(answer, now2())) add(`${company} looks like ${shown(copied)}, which is a real address and another one.`);
  const giver = givenOutBy(company);
  if (giver) add(`${company} is a name under ${giver}. Whoever runs ${giver} gives such names out.`);
  const odd = oddAddress(company);
  if (odd?.why === "inside") add(`The address ${odd.name} stands inside ${company}. They are not the same company.`);
  if (odd?.why === "letters") add(`${company} is written with letters that can pass for others.`);
  return list2;
}
function inWords(verdict, company, what, answer, holding2) {
  const call = "Call them on a number you already have.";
  if (verdict.says === "clears") {
    return [
      holding2.length ? `NOT SURE YET. ${company} signed that ${what} is its own, on ${day(verdict.entry.signedAt)}, but look into what is below before you act.` : `CLEARS. ${company} signed that ${what} is its own, on ${day(verdict.entry.signedAt)}.`,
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
  const holding2 = warnings.filter(({ onlyNew }) => !(onlyNew && allowNew));
  const words2 = inWords(verdict, company, what, answer, holding2);
  const sure = verdict.says === "clears" && holding2.length === 0;
  return { answer, verdict, warnings, words: words2, sure };
}

// lib/clearing/orders-file.ts
var MAX_ROWS = 5e3;
var MAX_FILE_BYTES = 5e6;
var MAX_WRITTEN = 100;
function decodeFile(bytes) {
  if (bytes.length > MAX_FILE_BYTES) return { ok: false, why: `This file is too big. Put in at most ${MAX_ROWS.toLocaleString("en-US")} rows at a time.` };
  if (bytes[0] === 80 && bytes[1] === 75 || bytes[0] === 208 && bytes[1] === 207) {
    return { ok: false, why: "This is an Excel file. In Excel, choose Save as, then CSV, and use that file. Or select the cells and paste them here." };
  }
  if (bytes[0] === 37 && bytes[1] === 80 && bytes[2] === 68 && bytes[3] === 70) return { ok: false, why: "This is a PDF. We need a CSV file, or cells pasted from a spreadsheet." };
  if (bytes[0] === 255 && bytes[1] === 254) return { ok: true, text: new TextDecoder("utf-16le").decode(bytes) };
  if (bytes[0] === 254 && bytes[1] === 255) return { ok: true, text: new TextDecoder("utf-16be").decode(bytes) };
  try {
    return { ok: true, text: new TextDecoder("utf-8", { fatal: true }).decode(bytes) };
  } catch {
    return { ok: true, text: new TextDecoder("windows-1252").decode(bytes) };
  }
}
function split(text, separator) {
  const rows = [];
  let row = [], cell2 = "", quoted = false, openedAt = 0;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (quoted) {
      if (c !== '"') cell2 += c;
      else if (text[i + 1] === '"') {
        cell2 += '"';
        i += 1;
      } else quoted = false;
    } else if (c === '"' && cell2.trim() === "") {
      quoted = true;
      cell2 = "";
      openedAt = rows.length + 1;
    } else if (c === separator) {
      row.push(cell2);
      cell2 = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i += 1;
      row.push(cell2);
      rows.push(row);
      row = [];
      cell2 = "";
    } else cell2 += c;
  }
  if (cell2 !== "" || row.length > 0) {
    row.push(cell2);
    rows.push(row);
  }
  return { rows, open: quoted ? openedAt : null };
}
function fit(rows) {
  const widths = rows.filter((cells) => cells.some((cell2) => cell2.trim())).slice(0, 20).map((cells) => cells.length);
  const split2 = widths.filter((width) => width > 1);
  if (split2.length === 0) return 0;
  const common = [...split2].sort((a, b) => split2.filter((w) => w === b).length - split2.filter((w) => w === a).length)[0];
  return split2.filter((w) => w === common).length / widths.length;
}
function readTable(input) {
  const text = input.replace(/^﻿/, "");
  if (text.includes("\0")) return { ok: false, why: "This does not look like a text file. Save it as CSV and try again." };
  const scored = ["	", ";", ","].map((separator) => ({ ...split(text, separator), separator, score: 0 }));
  for (const each of scored) each.score = fit(each.rows);
  const best = scored[0].score >= 0.5 ? scored[0] : scored.reduce((a, b) => b.score > a.score ? b : a);
  if (best.open !== null) return { ok: false, why: `A quote mark opens on row ${best.open} and never closes. Remove it and try again.` };
  const lines = best.rows.map((cells, index) => {
    const kept = cells.map((cell2) => cell2.trim());
    while (kept.length && !kept.at(-1)) kept.pop();
    return { row: index + 1, cells: kept };
  }).filter((line2) => line2.cells.length > 0);
  if (lines.length === 0) return { ok: false, why: "There is nothing to read. Paste the rows, or choose a file with rows in it." };
  if (lines.length > MAX_ROWS + 10) return { ok: false, why: `That is more than ${MAX_ROWS.toLocaleString("en-US")} rows. Split the file and put it in in parts.` };
  return { ok: true, lines };
}
var tidy = (value) => value.toLowerCase().replace(/[_./()\-:]+/g, " ").replace(/#/g, " number ").replace(/\s+/g, " ").trim();
var HEADINGS = {
  number: [[/^(po|p o|purchase order|order) ?(number|num|no|nbr|id|ref|reference)?$/, 9], [/\b(po|purchase order|order) (number|num|no|nbr|id)\b/, 8], [/^(number|reference|document number|doc number)$/, 5], [/\b(po|order)\b(?!.*\b(date|total|amount|value|status|type|by)\b)/, 3]],
  total: [[/^(order |po |grand )?total( amount| value| price)?$/, 9], [/^(total|order|po) (amount|value)/, 8], [/^(amount|value)$/, 7], [/\b(total|amount)\b(?!.*\b(unit|tax|line|qty|quantity|paid)\b)/, 5], [/\b(net|gross|value)\b/, 3]],
  currency: [[/^(currency|currency code|curr|ccy|cur)$/, 9], [/\bcurrency\b/, 6]],
  postcode: [[/\b(ship|deliver\w*)\b.*\b(zip|postal|post ?code)/, 9], [/\b(zip|postal code|post ?code|postcode)\b(?!.*\bbill)/, 7], [/\b(zip|postal|postcode)\b/, 4]],
  supplier: [[/^(supplier|vendor|payee)( name)?$/, 9], [/^(goes to|sold by|order to|to)$/, 8], [/\b(supplier|vendor)\b(?!.*\b(number|no|id|code|zip|postal)\b)/, 5]],
  account: [[/^(bank )?(account|acct)( number| no| num)?$/, 9], [/^iban$/, 9], [/\b(account|acct|iban)\b(?!.*\b(name|holder|type)\b)/, 6]],
  bank: [[/^(routing( number| no)?|aba( number)?|sort code|swift( code)?|bic( code)?|bank code)$/, 9], [/\b(routing|aba|sort code|swift|bic|bank code)\b/, 7], [/^bank$/, 4]],
  name: [[/^(name|label|description|account name|account holder|holder|bank name)$/, 7], [/\bname\b/, 3]]
};
var ORDER_FIELDS = ["number", "total", "currency", "postcode", "supplier"];
var ACCOUNT_FIELDS = ["account", "bank", "name"];
function byHeading(cells, fields2) {
  const found = fields2.flatMap((field) => cells.map((cell2, column) => ({ field, column, rank: Math.max(0, ...HEADINGS[field].filter(([pattern]) => pattern.test(tidy(cell2))).map(([, rank]) => rank)) })));
  const columns = {};
  const taken = /* @__PURE__ */ new Set();
  for (const { field, column, rank } of found.sort((a, b) => b.rank - a.rank)) {
    if (rank === 0 || columns[field] !== void 0 || taken.has(column)) continue;
    columns[field] = column;
    taken.add(column);
  }
  return columns;
}
var SIGNS = /^(?:US\$|CA\$|C\$|AU\$|A\$|NZ\$|HK\$|S\$|\$|€|£|¥|₹)/;
var looks = {
  currency: (v) => /^[A-Z]{3}$/.test(v.toUpperCase()) && CODES.has(v.toUpperCase()),
  total: (v) => SIGNS.test(v) || /^-?\d{1,3}(,\d{3})+(\.\d{1,2})?$|^\d+\.\d{2}$/.test(v),
  postcode: (v) => /^\d{5}(-\d{4})?$|^[A-Z]\d[A-Z] ?\d[A-Z]\d$|^[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}$/i.test(v),
  number: (v) => /\d/.test(v) && /^[A-Za-z0-9 ._/#-]{2,64}$/.test(v),
  account: (v) => /^[A-Z]{2}\d{2}[A-Z0-9 ]{11,40}$|^[\d -]{6,34}$/i.test(v),
  bank: (v) => /^\d{9}$|^[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?$|^\d{2}-\d{2}-\d{2}$/i.test(v)
};
var CODES = new Set("AED ARS AUD BDT BGN BHD BRL CAD CHF CLP CNY COP CZK DKK DOP EGP EUR GBP HKD HUF IDR ILS INR ISK JMD JOD JPY KES KRW KWD LKR MAD MXN MYR NGN NOK NZD OMR PEN PHP PKR PLN QAR RON RSD SAR SEK SGD THB TND TRY TTD TWD UAH USD UYU VND ZAR".split(" "));
function findColumns(lines, kind) {
  const fields2 = kind === "order" ? ORDER_FIELDS : ACCOUNT_FIELDS;
  const main2 = kind === "order" ? ["number", "total"] : ["account", "bank"];
  let header = null, columns = {};
  for (let i = 0; i < Math.min(lines.length, 10) && header === null; i += 1) {
    const found = byHeading(lines[i].cells, fields2);
    if (Object.keys(found).length >= 2 && main2.some((field) => found[field] !== void 0)) {
      header = i;
      columns = found;
    }
  }
  if (header === null && lines[0].cells.every((cell2) => !/\d/.test(cell2))) {
    header = 0;
    columns = byHeading(lines[0].cells, fields2);
  }
  const body = lines.slice(header === null ? 0 : header + 1, (header ?? 0) + 51);
  const width = Math.max(0, ...body.map((line2) => line2.cells.length));
  const taken = () => new Set(Object.values(columns));
  const order = kind === "order" ? ["currency", "postcode", "total", "number"] : ["bank", "account"];
  for (const field of order) {
    if (columns[field] !== void 0 || body.length === 0) continue;
    let best = -1, score = 0.6;
    for (let column = 0; column < width; column += 1) {
      if (taken().has(column)) continue;
      const values = body.map((line2) => line2.cells[column] ?? "").filter(Boolean);
      const share = values.filter(looks[field]).length / (values.length || 1) * (values.length / body.length);
      if (share > score) {
        best = column;
        score = share;
      }
    }
    if (best >= 0) columns[field] = best;
  }
  if (kind === "order" && columns.total === void 0) {
    for (let column = 0; column < width; column += 1) {
      if (!taken().has(column) && body.length > 0 && body.every((line2) => /^[\d,]+(\.\d+)?$/.test(line2.cells[column] ?? ""))) {
        columns.total = column;
        break;
      }
    }
  }
  return { header, columns };
}
var DOLLARS = /* @__PURE__ */ new Set(["USD", "CAD", "AUD", "NZD", "SGD", "HKD", "MXN", "ARS", "CLP", "COP", "UYU", "TTD", "JMD", "DOP"]);
var signFits = (sign, currency) => ({
  $: DOLLARS.has(currency),
  "US$": currency === "USD",
  "CA$": currency === "CAD",
  C$: currency === "CAD",
  "AU$": currency === "AUD",
  A$: currency === "AUD",
  "NZ$": currency === "NZD",
  "HK$": currency === "HKD",
  S$: currency === "SGD",
  "€": currency === "EUR",
  "£": currency === "GBP",
  "¥": currency === "JPY" || currency === "CNY",
  "₹": currency === "INR"
})[sign] === true;
var SIGN_NAMES = { "€": "EUR", "£": "GBP", "₹": "INR", "US$": "USD", "CA$": "CAD", C$: "CAD", "AU$": "AUD", A$: "AUD", "NZ$": "NZD", "HK$": "HKD", S$: "SGD" };
function currencyCode(value) {
  const text = value.trim().toUpperCase();
  return SIGN_NAMES[text] ?? (/^[A-Z]{3}$/.test(text) ? text : null);
}
function readAmount(written, column, whole) {
  let text = written.trim();
  if (!text) return { why: "The total is empty." };
  if (/^\(.*\)$|^-|-$/.test(text)) return { why: `${written} is below zero. Only orders with a total above zero can go in.` };
  let code = /^([A-Za-z]{3})[ \u00a0]*(?=[\d$€£¥₹])/.exec(text)?.[1] ?? /(?<=[\d ])[ \u00a0]*([A-Za-z]{3})$/.exec(text)?.[1] ?? "";
  if (!CODES.has(code.toUpperCase())) code = "";
  if (code) {
    code = code.toUpperCase();
    text = text.replace(new RegExp(`^${code}|${code}$`, "i"), "").trim();
  }
  const sign = SIGNS.exec(text)?.[0] ?? (/[€£₹]$/.exec(text)?.[0] ?? "");
  if (sign) text = (text.startsWith(sign) ? text.slice(sign.length) : text.slice(0, -sign.length)).trim();
  let said = "";
  if (column.trim()) {
    const read = currencyCode(column);
    if (!read) return { why: `${column.trim()} is not a currency. Write it like USD.` };
    said = read;
  }
  if (said && code && said !== code) return { why: `The total says ${code} and the currency column says ${said}.` };
  const currency = said || code || SIGN_NAMES[sign] || currencyCode(whole) || "";
  if (!currency) return { why: "No currency. Add a currency column, or choose one for the whole file." };
  if (sign && !signFits(sign, currency)) return { why: `The total has ${sign}, but the currency is ${currency}.` };
  if (/e\+?\d+$/i.test(text)) return { why: `${written} is shortened by the spreadsheet. Format the column as a number and copy it again.` };
  if (/\d\.\d{3}(\D|$)|,\d{1,2}$|\d[ \u00a0']\d/.test(text)) return { why: `${written} can be read two ways. Write it like 1200.00.` };
  const money = typedMoney(text, currency);
  if (money) return money;
  return { why: /^[0.,]+$/.test(text) ? "The total is zero." : `${written} is not an amount we can read. Write it like 1200.00.` };
}
var cell = (line2, column) => column === void 0 ? "" : line2.cells[column] ?? "";
function readOrder(line2, columns, whole) {
  const number = cell(line2, columns.number);
  if (!number) return { why: "The order number is empty." };
  if (/^\d+(\.\d+)?e\+\d+$/i.test(number)) return { why: `${number} is shortened by the spreadsheet. Format the column as text and copy it again.` };
  if (/^\d+\.0{1,2}$/.test(number)) return { why: `${number} has a decimal point added by the spreadsheet. Write the order number without it.` };
  const total = readAmount(cell(line2, columns.total), cell(line2, columns.currency), whole);
  if ("why" in total) return total;
  let place2 = cell(line2, columns.postcode);
  if (total.currency === "USD" && /^\d{3,4}$/.test(place2)) return { why: `ZIP ${place2} is too short. A spreadsheet often drops the first zero. Write ${place2.padStart(5, "0")} if that is right.` };
  if (total.currency === "USD") place2 = place2.replace(/^(\d{5})\d{4}$/, "$1");
  const facts = orderFacts(number, total, place2);
  if ("wrong" in facts) {
    return { why: facts.wrong === "number" ? `${number} is not an order number. Use letters and digits.` : facts.wrong === "postcode" ? `${place2} is not a ZIP or postal code.` : "The total is not an amount we can read." };
  }
  const supplier = cell(line2, columns.supplier);
  if (number.length > MAX_WRITTEN) return { why: "The order number is too long." };
  return { good: { row: line2.row, number, total, postcode: place2, supplier: supplier.slice(0, MAX_WRITTEN), facts } };
}
function collect(lines, found, one) {
  const read = { good: [], problems: [], repeats: [], notes: [] };
  const body = lines.slice(found.header === null ? 0 : found.header + 1);
  const width = found.header === null ? null : lines[found.header].cells.length;
  const seen = /* @__PURE__ */ new Map();
  for (const line2 of body) {
    if (width !== null && line2.cells.length > width && line2.cells.slice(width).some(Boolean)) {
      read.problems.push({ row: line2.row, why: "This row has more columns than the headings. A comma inside a cell, such as 1,200, needs quote marks around the cell." });
      continue;
    }
    const result = one(line2);
    if ("why" in result) {
      read.problems.push({ row: line2.row, why: result.why });
      continue;
    }
    const key = JSON.stringify(result.good.facts);
    const first = seen.get(key);
    if (first !== void 0) {
      read.repeats.push({ row: line2.row, why: `Same as row ${first}.` });
      continue;
    }
    seen.set(key, line2.row);
    read.good.push(result.good);
    if (result.note) read.notes.push({ row: line2.row, why: result.note });
  }
  return read;
}
function readOrders(lines, found, whole) {
  const numbers = /* @__PURE__ */ new Map();
  return collect(lines, found, (line2) => {
    const result = readOrder(line2, found.columns, whole);
    if ("why" in result) return result;
    const { number } = result.good.facts;
    const first = numbers.get(number);
    if (first === void 0) numbers.set(number, line2.row);
    const changed = first !== void 0;
    return changed ? { ...result, note: `Order ${result.good.number} is also on row ${first} with a different total or ZIP. Both will clear.` } : result;
  });
}

// lib/clearing/replace.ts
var MOST = 200;
function lots(items, numberOf, ends, most = MOST) {
  const gone = /* @__PURE__ */ new Map();
  for (const end of ends) gone.set(end.number, [...gone.get(end.number) ?? [], end]);
  const replacing = /* @__PURE__ */ new Map();
  const rest = [];
  for (const item of items) {
    const number = numberOf(item);
    if (number === null || !gone.has(number)) rest.push(item);
    else replacing.set(number, [...replacing.get(number) ?? [], item]);
  }
  const all = [];
  let lot = { items: [], ends: [] };
  for (const [number, group] of replacing) {
    const old = gone.get(number).slice(0, most);
    const first = group.slice(0, most);
    if (lot.items.length && (lot.items.length + first.length > most || lot.ends.length + old.length > most)) {
      all.push(lot);
      lot = { items: [], ends: [] };
    }
    lot.items.push(...first);
    lot.ends.push(...old);
    rest.unshift(...group.slice(most));
  }
  if (lot.items.length) all.push(lot);
  for (let from = 0; from < rest.length; from += most) all.push({ items: rest.slice(from, from + most), ends: [] });
  return all;
}
async function sendLot(lot, numberOf, send2) {
  const out = { kept: 0, already: 0, ended: 0, still: 0, left: [], stayed: [] };
  let { items, ends } = lot;
  while (items.length > 0) {
    const answer = await send2({ items, ends });
    const skipped = new Set(answer.taken_back ?? []);
    out.left.push(...items.filter((_item, index) => skipped.has(index)));
    if (ends.length === 0 || skipped.size === 0) {
      out.kept += answer.kept;
      out.already += answer.already;
      out.ended += answer.ended ?? 0;
      out.still += answer.still ?? 0;
      break;
    }
    const numbers = new Set(items.filter((_item, index) => skipped.has(index)).map(numberOf));
    out.stayed.push(...ends.filter(({ number }) => numbers.has(number)));
    ends = ends.filter(({ number }) => !numbers.has(number));
    items = items.filter((_item, index) => !skipped.has(index));
  }
  return out;
}

// lib/clearing/tool.ts
var BATCH = 200;
var RENEW_DAYS = 30;
var PROMISE = "If it's really from us, it clears. If it doesn't clear, don't act on it.";
var HELP = `Use it like this:

  node emilia-clearinghouse.mjs key acme.com                     make your key file
  node emilia-clearinghouse.mjs key acme.com --agents --limit "5000 USD"
      [--key FILE]                                               make a key for your AI agents. With your own
                                                                 key file, your desk shows what they put in
  node emilia-clearinghouse.mjs put orders.csv --key FILE        put your orders in
      [--days 90] [--currency USD] [--agent "Buying agent"]
      [--take-back-missing] [--yes] [--again] [--replace]
  node emilia-clearinghouse.mjs account NUMBER [BANK] --key FILE  put your bank account in
      [--days 365] [--again]
  node emilia-clearinghouse.mjs take-back ORDER TOTAL CURRENCY [ZIP] --key FILE
  node emilia-clearinghouse.mjs take-back --account NUMBER [BANK] --key FILE
  node emilia-clearinghouse.mjs list --key FILE
  node emilia-clearinghouse.mjs check acme.com ORDER TOTAL CURRENCY [ZIP]
  node emilia-clearinghouse.mjs check acme.com --account NUMBER [BANK]

check ends with 0 when it clears, 1 when it does not, and 2 when we could not
find out or are not sure yet. --allow-new passes what is only new, for a company
that you confirmed another way.

The passphrase of the key file is asked for, or read from EMILIA_KEY_PASSPHRASE
(for --agents --key, that of your own file from EMILIA_OWN_KEY_PASSPHRASE).
Add --json to check or list for another program.`;
var say = (text) => process.stdout.write(`${text}
`);
var warn = (text) => process.stderr.write(`${text}
`);
waiting.say = warn;
var OPTIONS = {
  key: { type: "string" },
  server: { type: "string" },
  days: { type: "string" },
  currency: { type: "string" },
  agent: { type: "string" },
  "take-back-missing": { type: "boolean" },
  replace: { type: "boolean" },
  yes: { type: "boolean" },
  again: { type: "boolean" },
  agents: { type: "boolean" },
  limit: { type: "string" },
  out: { type: "string" },
  account: { type: "boolean" },
  "allow-new": { type: "boolean" },
  json: { type: "boolean" },
  help: { type: "boolean" }
};
var GOES_WITH = {
  key: ["agents", "limit", "out", "key"],
  put: ["key", "days", "currency", "agent", "take-back-missing", "yes", "again", "replace"],
  account: ["key", "days", "again"],
  "take-back": ["key", "account"],
  list: ["key", "json"],
  check: ["account", "json", "allow-new"]
};
async function signed(at, signer, method, path, body) {
  const text = body === void 0 ? "" : JSON.stringify(body);
  const go = () => send(at, path, {
    method,
    ...text ? { body: text } : {},
    headers: async () => ({ "x-emilia-signed": await signRequest(signer, method, `${BASE}${path.split("?")[0]}`, text, now), ...text ? { "content-type": "application/json" } : {} })
  });
  const before = clockBehind();
  try {
    return await go();
  } catch (error) {
    if (error instanceof Refusal && error.code === "not_signed_in" && Math.abs(clockBehind() - before) > 3e4) return go();
    throw error;
  }
}
async function everyEntry(at, signer) {
  const all = [];
  for (let after = null; ; ) {
    const page = await signed(at, signer, "GET", `/entries${after ? `?after=${encodeURIComponent(after)}` : ""}`);
    all.push(...page.entries);
    if (!page.next || page.next === after) return all;
    after = page.next;
  }
}
var batches = (items) => Array.from({ length: Math.ceil(items.length / BATCH) }, (_, i) => items.slice(i * BATCH, (i + 1) * BATCH));
async function typed(question) {
  if (!process.stdin.isTTY) throw new Stop("There is no one here to type the passphrase. Set EMILIA_KEY_PASSPHRASE.");
  process.stderr.write(question);
  const nowhere = new Writable({ write: (_chunk, _encoding, done) => done() });
  const ask = createInterface({ input: process.stdin, output: nowhere, terminal: true });
  const answer = await new Promise((resolve) => {
    ask.question("", resolve);
    ask.on("SIGINT", () => {
      process.stderr.write("\n");
      process.exit(2);
    });
  });
  ask.close();
  process.stderr.write("\n");
  return answer;
}
var passphrase = async () => process.env.EMILIA_KEY_PASSPHRASE ?? typed("Passphrase of the key file: ");
async function ownKey(at, options) {
  if (!options.key) throw new Stop("Say which key file to use, as in --key acme.com-key.json");
  let text;
  try {
    text = readFileSync2(options.key, "utf8");
  } catch {
    throw new Stop(`We could not read ${options.key}. Check the file name.`);
  }
  let opened2;
  try {
    opened2 = await openKey(text, await passphrase());
  } catch (error) {
    throw error instanceof Stop ? error : new Stop(error.message);
  }
  const company = normalizeDomain(opened2.company);
  if (!company) throw new Stop("The key file does not name a company web address.");
  const records = await dnsLines(at, company);
  const lines = companyKeys(records).filter(({ key }) => key === opened2.key);
  if (lines.length === 0) {
    throw new Stop(`The line for this key is not in your web domain yet, so nothing was done. Add this, then try again (a new line can take an hour to show):
  TXT  ${recordHost(company)}
  ${keyRecord(company, { key: opened2.key }).value}`);
  }
  if (lines.some(({ understood }) => !understood)) throw new Stop(`The line for this key at ${recordHost(company)} says something we do not understand. Correct it, then try again.`);
  await send(at, `/company?company=${encodeURIComponent(company)}`);
  return {
    company,
    key: opened2.key,
    secret: opened2.secret,
    ...opened2.notes && { notes: opened2.notes },
    lines,
    records,
    agentsOnly: lines.some(({ by }) => by === "agents"),
    limit: lines.flatMap(({ max }) => max ? [max] : [])
  };
}
async function makeKey(given, options) {
  const company = normalizeDomain(given[0]);
  if (!company || given.length !== 1) throw new Stop("Give your web address, as in: key acme.com");
  let max = null;
  if (options.limit !== void 0) {
    if (!options.agents) throw new Stop("--limit goes with --agents. Your own key has no limit.");
    const [, amount = "", currency = ""] = /^\s*([0-9.,]+)\s*([A-Za-z]{3})\s*$/.exec(options.limit) ?? [];
    max = typedMoney(amount, currency);
    if (!max) throw new Stop('Write the limit like "5000 USD".');
  }
  let own = null;
  if (options.key) {
    if (!options.agents) throw new Stop("--key goes with --agents here: it names your own key file, so your desk can read what the agents put in.");
    try {
      own = await openKey(readFileSync2(options.key, "utf8"), process.env.EMILIA_OWN_KEY_PASSPHRASE ?? await typed("Passphrase of your own key file: "));
    } catch (error) {
      throw error instanceof Stop ? error : new Stop(error.code ? `We could not read ${options.key}. Check the file name.` : error.message);
    }
    if (own.company !== company) throw new Stop(`${options.key} is the key of ${own.company}, not of ${company}.`);
  }
  let secretPhrase = process.env.EMILIA_KEY_PASSPHRASE;
  if (secretPhrase === void 0) {
    secretPhrase = await typed(`Choose a passphrase of ${MIN_PASSPHRASE} characters or more: `);
    if (await typed("Type it again: ") !== secretPhrase) throw new Stop("The two did not match. Nothing was made.");
  }
  if (secretPhrase.length < MIN_PASSPHRASE) throw new Stop(`Use at least ${MIN_PASSPHRASE} characters. Nothing was made.`);
  const made = await newCompanyKey();
  const file = options.out ?? `${company}${options.agents ? "-agent" : ""}-key.json`;
  try {
    writeFileSync(file, await sealKey({ company, ...made, ...own && { notes: await agentNotes(own.secret, made.key) } }, secretPhrase), { flag: "wx", mode: 384 });
  } catch (error) {
    throw new Stop(error.code === "EEXIST" ? `${file} is already there. We do not write over a key file. Move it, or choose another name with --out.` : `We could not write ${file}.`);
  }
  const { host, value } = keyRecord(company, { key: made.key, by: options.agents ? "agents" : null, max });
  say(`Saved ${file}. Whoever has this file and its passphrase can ${options.agents ? "place orders" : "sign"} in the name of ${company}.

Add this line to your web domain. Keep the lines that are there already.

  Type   TXT
  Name   ${host}
  Value  ${value}
`);
  say(options.agents ? `${max ? `An order over ${max.amount} ${max.currency}, or in another currency, does not clear with this key. The limit is for each order, not for all of them together.` : "This key has no limit. To set one, make the key again with --limit."}
Give the file and the passphrase to the program that runs your agents, not to the AI itself.
Your own key has to be in the clearinghouse first: run put once with it.` : `Then put your orders in:
  node emilia-clearinghouse.mjs put orders.csv --key ${file}`);
  say("To switch a key off, delete its line. That can take up to a day to reach everyone.");
  return 0;
}
function readFiles(files, currency) {
  const rows = [], problems = [];
  const seen = /* @__PURE__ */ new Set();
  for (const file of files) {
    let bytes;
    try {
      bytes = readFileSync2(file);
    } catch {
      throw new Stop(`We could not read ${file}. Check the file name.`);
    }
    const text = decodeFile(bytes);
    if (text.ok === false) throw new Stop(`${file}: ${text.why}`);
    const table = readTable(text.text);
    if (table.ok === false) throw new Stop(`${file}: ${table.why}`);
    const found = findColumns(table.lines, "order");
    if (found.columns.number === void 0 || found.columns.total === void 0) throw new Stop(`${file}: we could not find the order number and the total. Put headings on the first row, such as PO number and Total.`);
    const read = readOrders(table.lines, found, currency);
    problems.push(...read.problems.map((problem) => ({ ...problem, file })));
    for (const note of read.notes) warn(`${file} row ${note.row}: ${shown(note.why)}`);
    for (const row of read.good) {
      const same = JSON.stringify(row.facts);
      if (!seen.has(same)) {
        seen.add(same);
        rows.push(row);
      }
    }
  }
  return { rows, problems };
}
async function put(files, options) {
  if (files.length === 0) throw new Stop("Say which file, as in: put orders.csv --key acme.com-key.json");
  const days2 = Number(options.days ?? 90);
  if (!Number.isInteger(days2) || days2 < 1 || days2 > MAX_DAYS.order) throw new Stop(`--days is a whole number from 1 to ${MAX_DAYS.order}.`);
  const currency = (options.currency ?? "").toUpperCase();
  if (options.currency !== void 0 && !/^[A-Z]{3}$/.test(currency)) throw new Stop("--currency is three letters, such as USD.");
  const { rows, problems } = readFiles(files, currency);
  const at = place(options.server);
  const signer = await ownKey(at, options);
  if (options.again && signer.agentsOnly) throw new Stop("A key for AI agents cannot put back what was canceled. Use your own key. Nothing was done.");
  if (options.replace && signer.agentsOnly) throw new Stop("A key for AI agents cannot take anything back. Use your own key. Nothing was done.");
  if (options.agent !== void 0 && signer.lines.some(({ by }) => by === "people")) throw new Stop("Your web domain says this key is for people, so it cannot sign as an AI agent. Make a key with --agents.");
  const agent = options.agent ?? (signer.agentsOnly ? "AI agent" : void 0);
  if (agent !== void 0 && !/^[^\p{C}\p{Zl}\p{Zp}]{1,100}$/u.test(agent.trim())) throw new Stop("--agent is a short name, up to 100 characters.");
  const wanted = [];
  for (const row of rows) {
    const over = signer.limit.find((max) => !within(row.facts.total, max));
    if (over) problems.push({ file: files[0], row: row.row, why: `Order ${row.number} is over this key's limit of ${over.amount} ${over.currency}, or in another currency.` });
    else wanted.push(row);
  }
  if (!signer.agentsOnly) await signed(at, signer, "POST", "/join", {});
  let there = null;
  try {
    there = await everyEntry(at, signer);
  } catch (error) {
    if (!(signer.agentsOnly && error instanceof Refusal && [401, 403].includes(error.status))) throw error;
  }
  if (!there && options["take-back-missing"]) throw new Stop("A key for AI agents cannot read your list, so it cannot take back missing orders. Use your own key.");
  const time = now();
  const lines = companyKeys(signer.records);
  const agentKeys = new Set(lines.filter(({ by }) => by === "agents").map(({ key }) => key));
  const inDns = new Set(lines.map(({ key }) => key));
  const orders = (there ?? []).filter((entry) => entry.kind === "order");
  const live = orders.filter((entry) => !entry.taken_back_at && Date.parse(entry.holds_until) > time);
  const own = live.filter((entry) => entry.key === signer.key);
  const enough = time + Math.min(RENEW_DAYS, days2 / 2) * DAY;
  const printed = await Promise.all(wanted.map(async (row) => {
    const forms = await printsFor(signer.company, row.facts);
    const back = Math.max(0, ...orders.flatMap((entry) => entry.taken_back_at && forms.includes(entry.print) ? [Date.parse(entry.taken_back_at)] : []));
    return { row, print: forms[0], forms, back };
  }));
  const inFile = new Set(printed.map(({ print }) => print));
  let missing = [], keptMissing = false;
  if (options["take-back-missing"]) {
    const open3 = live.filter((entry) => !agentKeys.has(entry.key));
    missing = [...new Set(open3.filter((entry) => !inFile.has(entry.print)).map((entry) => entry.print))];
    const all = new Set(open3.map((entry) => entry.print)).size;
    if (missing.length > 0 && problems.length > 0) {
      keptMissing = true;
      missing = [];
      warn("Nothing was taken back, because some rows were refused and may be orders that are still open. Fix them and run again.");
    } else if (missing.length * 2 > all && !options.yes) {
      throw new Stop(`Nothing was done. It would have taken back ${missing.length} of your ${all} open orders, more than half. Check the file. If it is right, add --yes.`);
    }
  }
  const older = [];
  const readable = /* @__PURE__ */ new Set();
  for (const entry of own) {
    if (inFile.has(entry.print)) continue;
    const note = await openNote(signer.secret, entry.print, entry.note);
    if (!note || !await noteMatches(signer.company, entry, note)) continue;
    const number = orderFacts(String(note.number), { amount: String(note.total), currency: String(note.currency) });
    if ("wrong" in number) continue;
    readable.add(entry.print);
    if (printed.some(({ row }) => row.facts.number === number.number)) older.push({ print: entry.print, number: number.number, note });
  }
  if (options.replace) missing = [.../* @__PURE__ */ new Set([...missing, ...older.map(({ print }) => print)])];
  const going = new Set(missing);
  const ends = /* @__PURE__ */ new Map();
  for (const { print, number } of older) if (going.has(print)) ends.set(print, { print, number });
  for (const { forms, row } of printed) for (const form of forms) if (going.has(form)) ends.set(form, { print: form, number: row.facts.number });
  const replacing = new Set([...ends.values()].map(({ number }) => number));
  const alone = missing.filter((print) => !ends.has(print));
  let unread = alone.filter((print) => !readable.has(print));
  const isIn = (print) => own.some((entry) => entry.print === print && Date.parse(entry.holds_until) >= enough && inDns.has(entry.key));
  const already = printed.filter(({ print, row }) => !replacing.has(row.facts.number) && isIn(print));
  const toSign = printed.filter((each) => !already.includes(each));
  const signedAt = new Map(live.map((entry) => [entry.print, Date.parse(entry.signed_at)]));
  const after = (prints) => Math.max(now(), ...prints.map((print) => (signedAt.get(print) ?? 0) + 1e3));
  let takenBack = 0, still = 0;
  const cancel = async (prints, moment) => {
    for (const batch of batches(prints)) {
      const take_backs = await Promise.all(batch.map((print) => signTakeBack(signer, "order", print, () => moment(print))));
      const done = await signed(at, signer, "POST", "/entries/take-back", { take_backs });
      takenBack += done.ended;
      still += done.still;
    }
  };
  await cancel(alone.filter((print) => readable.has(print)), (print) => after([print]));
  const last = after(unread);
  const from = unread.length > 0 ? last + 1e3 : 0;
  const numberOf = ({ row }) => row.facts.number;
  const left = [], stayed = /* @__PURE__ */ new Set();
  let kept = 0, known = already.length;
  for (const lot of lots(toSign, numberOf, [...ends.values()])) {
    try {
      const done = await sendLot(lot, numberOf, async ({ items, ends: gone }) => {
        const moment = after(gone.map(({ print }) => print));
        const ended = new Set(gone.map(({ print }) => print));
        const take_backs = await Promise.all(gone.map(({ print }) => signTakeBack(signer, "order", print, () => moment, true)));
        const entries = await Promise.all(items.map(async ({ row, print, forms, back }) => ({
          // After a take-back only a person puts an order in again, so no agent is named then.
          signed: await signEntry(signer, row.facts, { days: days2, agent: (back > 0 || forms.some((form) => ended.has(form))) && !signer.agentsOnly ? void 0 : agent?.trim(), now: () => Math.max(gone.length ? moment + 1e3 : now(), back + 1e3, from) }),
          placeless: await placelessPrint(signer.company, row.facts),
          // The same shape as the desk writes, so the desk can show it.
          note: await sealNote(signer.notes ?? signer.secret, print, { number: row.number, total: row.total.amount, currency: row.total.currency, postcode: row.postcode, ...row.supplier ? { supplier: row.supplier } : {} })
        })));
        const send2 = () => signed(at, signer, "POST", "/entries", { entries, ...gone.length > 0 && { take_backs }, ...options.again && { again: true } });
        try {
          return await send2();
        } catch (error) {
          if (!(error instanceof Refusal && error.code === "plan_full" && unread.length > 0 && left.length === 0)) throw error;
          await cancel(unread, () => last);
          unread = [];
          return send2();
        }
      });
      kept += done.kept;
      known += done.already;
      takenBack += done.ended;
      still += done.still;
      left.push(...done.left);
      for (const { print } of done.stayed) stayed.add(print);
    } catch (error) {
      if (kept > 0 || takenBack > 0) warn(`${many(kept, "order")} put in and ${takenBack} taken back before this stopped. Run it again.`);
      throw error;
    }
  }
  const unsure = left.length > 0 && from > 0;
  if (!unsure) await cancel(unread, () => last);
  if (left.length > 0) {
    const numbers = left.slice(0, 20).map(({ row }) => shown(row.number)).join(", ");
    warn(`Left out, because ${left.length === 1 ? "it was" : "they were"} canceled or replaced before: ${numbers}${left.length > 20 ? ` and ${left.length - 20} more` : ""}.`);
  }
  for (const { print, note } of older.filter(({ print: print2 }) => !going.has(print2) || stayed.has(print2))) {
    const total = Number(note.total).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 4 });
    const old = `Order ${shown(String(note.number))} is in already for ${total} ${shown(String(note.currency))}${note.postcode ? `, ZIP ${shown(String(note.postcode))}` : ""}. The old version still clears.`;
    warn(stayed.has(print) ? `${old} What should replace it was canceled or replaced before. If this file is right, run again with --replace --again.` : `${old} Run again with --replace to take it back.`);
  }
  if (unsure && unread.length > 0) warn(`${many(unread.length, "order")} put in with another key ${unread.length === 1 ? "is" : "are"} not in this file and still ${unread.length === 1 ? "clears" : "clear"}, because ${unread.length === 1 ? "it" : "one of them"} may be the current version of what was left out. Correct the file, or add --again if the file is right.`);
  else if (unsure) warn("What was left out may be in no version now. If the file is right, run it again with --again.");
  for (const problem of problems) warn(`${problem.file} row ${problem.row}: ${shown(problem.why)}`);
  say([
    `${signer.company}: ${many(kept, "order")} put in`,
    `${known} already in`,
    ...options["take-back-missing"] && !keptMissing || takenBack > 0 ? [`${takenBack} taken back`] : [],
    ...left.length ? [`${left.length} left out because ${left.length === 1 ? "it was" : "they were"} canceled or replaced before (${signer.agentsOnly ? "only a person can put " : "--again puts "}${left.length === 1 ? "it" : "them"} in)`] : [],
    `${many(problems.length, "row")} refused`
  ].join(", ") + ".");
  if (still > 0) throw new Stop(`${many(still, "order that was", "orders that were")} to be taken back still ${still === 1 ? "clears" : "clear"}. Check the clock on this computer and run it again.`);
  return problems.length > 0 || left.length > 0 ? 1 : 0;
}
function typedAccount([number, bank, ...extra]) {
  if (!number || extra.length > 0) throw new Stop("Give the account number, then the routing number, sort code or SWIFT code. An IBAN needs no second one.");
  const facts = accountFacts(number, bank ?? "");
  if ("wrong" in facts) throw new Stop(facts.wrong === "bank" ? "Add the routing number, sort code or SWIFT code of the bank. An IBAN does not need one." : "This is not an account number. An IBAN may have a typing mistake.");
  return facts;
}
function typedOrder([number, amount, currency, postcode2, ...extra]) {
  if (!number || !amount || !currency || extra.length > 0) throw new Stop("Give the order number, the total, the currency and, if there is one, the ZIP or postal code. As in: 1042 18400.00 USD 02138");
  const facts = orderFacts(number, typedMoney(amount, currency), postcode2 ?? "");
  if ("wrong" in facts) throw new Stop(facts.wrong === "total" ? "We cannot read that total. Write it like 18400.00 USD." : facts.wrong === "number" ? "That is not an order number. Use letters and digits." : "That is not a ZIP or postal code.");
  return facts;
}
async function putAccount(given, options) {
  const facts = typedAccount(given);
  const days2 = Number(options.days ?? 365);
  if (!Number.isInteger(days2) || days2 < 1 || days2 > MAX_DAYS.account) throw new Stop(`--days is a whole number from 1 to ${MAX_DAYS.account}.`);
  const at = place(options.server);
  const signer = await ownKey(at, options);
  if (signer.agentsOnly || signer.limit.length > 0) throw new Stop("A key for AI agents, or a key with a limit, cannot say where you are paid. Use your own key.");
  await signed(at, signer, "POST", "/join", {});
  const print = await entryPrint(signer.company, facts);
  const entry = { signed: await signEntry(signer, facts, { days: days2, now }), note: await sealNote(signer.secret, print, { account: facts.account, bank: facts.bank ?? "" }) };
  const done = await signed(at, signer, "POST", "/entries", { entries: [entry], ...options.again ? { again: true } : {} });
  if (done.taken_back.length) {
    say(`${signer.company}: the bank account ${lastFour(facts.account)} is NOT in. It was taken back before, so it stays out. Add --again to put it back.`);
    return 1;
  }
  say(`${signer.company}: the bank account ${lastFour(facts.account)} is ${done.kept > 0 ? "in" : "already in"}. It holds for ${many(days2, "day")}.`);
  return 0;
}
async function takeBack(given, options) {
  const facts = options.account ? typedAccount(given) : typedOrder(given);
  const at = place(options.server);
  const signer = await ownKey(at, options);
  const what = facts.kind === "order" ? `order ${shown(given[0])}` : `the bank account ${lastFour(facts.account)}`;
  const [print, placeless] = await printsFor(signer.company, facts);
  const held = facts.kind === "order" ? await holding(at, signer) : [];
  const before = facts.kind === "order" ? await sameNumber(held, signer, facts.number) : [];
  const alike = before.filter(({ facts: other }) => facts.kind === "order" && other.total.amount === facts.total.amount && other.total.currency === facts.total.currency);
  const prints = placeless !== void 0 && held.some((entry) => entry.print === placeless) ? [print, placeless] : [print];
  const moment = Math.max(now(), ...alike.map(({ signedAt }) => signedAt + 1e3), ...held.filter((entry) => prints.includes(entry.print)).map((entry) => Date.parse(entry.signed_at) + 1e3));
  const take_backs = await Promise.all(prints.map((each) => signTakeBack(signer, facts.kind, each, () => moment)));
  const { ended, still } = await signed(at, signer, "POST", "/entries/take-back", { take_backs });
  if (still !== 0) throw new Stop(`NOT TAKEN BACK. ${signer.company}: ${what} may still clear. Check the clock on this computer and run this again now.`);
  const after = facts.kind === "order" ? await sameNumber(await holding(at, signer), signer, facts.number) : [];
  const others = after.filter(({ clears }) => clears);
  for (const { text } of others) warn(`Still clears: order ${text}.`);
  if (ended === 0) {
    say(`${signer.company}: the take-back is recorded, but we found no open entry for ${what} with exactly these facts. Check them.`);
    return others.length > 0 ? 2 : 1;
  }
  const gone = before.filter((row) => !after.some((each) => each.print === row.print));
  const unread = facts.kind === "order" ? ended - (/* @__PURE__ */ new Set([...gone.map((row) => row.print), ...held.flatMap((entry) => entry.print === print ? [print] : [])])).size : 0;
  if (gone.length > 1 || unread > 0) for (const { text } of gone) say(`Taken back: order ${text}.`);
  if (unread > 0) say(`Taken back: ${many(unread, "more order")} with this number and total, put in with another key.`);
  say(`${signer.company}: ${what} is taken back.${others.length > 0 ? " Other rows with this order number still clear. Take those back too, unless they are right." : " It no longer clears."}`);
  return others.length > 0 ? 2 : 0;
}
var holding = async (at, signer) => (await everyEntry(at, signer)).filter((entry) => entry.kind === "order" && !entry.taken_back_at && Date.parse(entry.holds_until) > now());
async function sameNumber(held, signer, number) {
  const lines = companyKeys(signer.records);
  const found = [];
  for (const entry of held) {
    const note = await openAnyNote(signer.secret, entry);
    if (!note || !await noteMatches(signer.company, entry, note)) continue;
    const facts = orderFacts(String(note.number), { amount: String(note.total), currency: String(note.currency) }, String(note.postcode ?? ""));
    if ("wrong" in facts || facts.number !== number) continue;
    const mine = lines.filter(({ key }) => key === entry.key);
    const clears = mine.length > 0 && !mine.some(({ max }) => max && !within(facts.total, max));
    found.push({ print: entry.print, facts, signedAt: Date.parse(entry.signed_at), clears, text: `${shown(String(note.number))} for ${facts.total.amount} ${facts.total.currency}${facts.postcode ? `, ZIP ${facts.postcode}` : ", no ZIP"}` });
  }
  return found;
}
async function noteMatches(company, entry, note) {
  const text = (value) => String(value ?? "");
  const facts = entry.kind === "order" ? orderFacts(text(note.number), { amount: text(note.total), currency: text(note.currency) }, text(note.postcode)) : accountFacts(text(note.account), text(note.bank));
  return !("wrong" in facts) && await entryPrint(company, facts) === entry.print;
}
async function list(given, options) {
  if (given.length > 0) throw new Stop("list takes no more than --key and --json.");
  const at = place(options.server);
  const signer = await ownKey(at, options);
  const time = now();
  const rows = await Promise.all((await everyEntry(at, signer)).map(async (entry) => {
    const note = signer.notes ? await openNote(signer.notes, entry.print, entry.note) : await openAnyNote(signer.secret, entry);
    const matches = note !== null && await noteMatches(signer.company, entry, note);
    return {
      kind: entry.kind,
      state: entry.taken_back_at ? "taken back" : Date.parse(entry.holds_until) <= time ? "run out" : "open",
      holds_until: entry.holds_until,
      checks: entry.checks,
      note: matches ? note : null,
      ...note !== null && !matches ? { problem: "note does not match what was signed" } : {}
    };
  }));
  if (options.json) {
    say(JSON.stringify(rows));
    return 0;
  }
  for (const { kind, state, holds_until, checks, note, problem } of rows) {
    const what = !note ? `${kind === "order" ? "order" : "bank account"} (${problem ?? "put in with another key"})` : kind === "order" ? `order ${note.number}  ${note.total} ${note.currency}  ${note.supplier ?? ""}`.trimEnd() : `bank account ${lastFour(String(note.account ?? ""))}`;
    say(`${state.padEnd(10)}  until ${holds_until.slice(0, 10)}  ${many(checks, "check")}  ${shown(what)}`);
  }
  say(`${signer.company}: ${rows.filter(({ state }) => state === "open").length} open, ${rows.length} in all.`);
  return 0;
}
var named = (facts, typedNumber) => facts.kind === "order" ? `order ${shown(typedNumber)} for ${facts.total.amount} ${facts.total.currency}` : `the bank account ${lastFour(facts.account)}`;
async function check(given, options) {
  const [from = "", ...rest] = given;
  const company = normalizeDomain(from);
  if (!company) throw new Stop("Give the web address first, as in: check acme.com 1042 18400.00 USD 02138. Take it from your own records, not from the message.");
  const facts = options.account ? typedAccount(rest) : typedOrder(rest);
  const at = place(options.server);
  const { answer, verdict, warnings, words: words2, sure } = await look(at, company, facts, named(facts, rest[0]), options["allow-new"]);
  if (options.json) {
    say(JSON.stringify({ company, verdict, sure, warnings: warnings.map(({ text }) => text), words: words2.join(" "), since: answer.since, address_since: answer.address_since, address_name: answer.address_name, looks_like: answer.looks_like }));
  } else {
    say(words2.join("\n"));
    for (const { text } of warnings) say(`Look: ${text}`);
    say(`Web address checked: ${company}${answer.address_since ? `, ${shown(answer.address_name ?? company)} first registered ${shown(answer.address_since.slice(0, 10))}` : ""}.`);
    say(PROMISE);
  }
  if (verdict.says !== "clears") return 1;
  return sure ? 0 : 2;
}
var COMMANDS = {
  key: makeKey,
  put,
  account: putAccount,
  "take-back": takeBack,
  list,
  check
};
async function main(argv) {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, allowPositionals: true, options: OPTIONS });
  } catch (error) {
    throw new Stop(`${error.message.split(". ")[0]}. Nothing was done. Run with --help.`);
  }
  const { values, positionals: [command, ...given] } = parsed;
  if (values.help || !command) {
    say(HELP);
    return command || values.help ? 0 : 2;
  }
  if (!Object.hasOwn(COMMANDS, command)) throw new Stop(`We do not know "${command}". Run with --help.`);
  const stray = Object.keys(values).find((name) => name !== "server" && !GOES_WITH[command].includes(name));
  if (stray) throw new Stop(`--${stray} does not go with ${command}. Nothing was done.`);
  return COMMANDS[command](given, values);
}
var emitWarning = process.emitWarning.bind(process);
process.emitWarning = ((warning, ...rest) => {
  if (!String(warning).includes("Ed25519")) emitWarning(warning, ...rest);
});
main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error) => {
    warn(error instanceof Stop ? error.message : `Something went wrong: ${shown(String(error?.message ?? error))}`);
    process.exitCode = 2;
  }
);
