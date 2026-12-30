// @ts-nocheck — runnable example, plain JavaScript.
// SPDX-License-Identifier: Apache-2.0
// Made from lib/exchange/commitment.ts by scripts/build-signed-orders.mjs. Do not edit.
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

// lib/exchange/details.ts
var JOB = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/;
var AMOUNT = /^(0|[1-9][0-9]{0,11})(\.[0-9]{1,4})?$/;
var HIDDEN = /[\p{C}\p{Zl}\p{Zp}]/u;
var BLANK = /[\p{Default_Ignorable_Code_Point}\u2800]/u;
var SHOWN = /[^\s\p{Default_Ignorable_Code_Point}\u2800]/u;
var plain = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
var only = (value, keys) => Object.keys(value).length === keys.length && keys.every((k) => Object.hasOwn(value, k));
var cleanText = (value, max) => typeof value === "string" && value.trim() === value && value.length > 0 && value.length <= max && !HIDDEN.test(value) && SHOWN.test(value);
var isJob = (value) => typeof value === "string" && JOB.test(value);
var isMoney = (value) => plain(value) && only(value, ["amount", "currency"]) && typeof value.amount === "string" && AMOUNT.test(value.amount) && typeof value.currency === "string" && /^[A-Z]{3}$/.test(value.currency);
var isZero = ({ amount }) => /^[0.]+$/.test(amount);
var THREE_DECIMALS = ["BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"];
var readsOneWay = ({ amount, currency }) => !/^[1-9]\d*\.\d{3}$/.test(amount) || THREE_DECIMALS.includes(currency);
var amounts = (details) => Object.values(details).filter(isMoney);
function isFields(value) {
  if (!plain(value)) return false;
  const entries = Object.entries(value);
  const labels = entries.map(([, field]) => plain(field) ? String(field.label).normalize("NFKC").toLowerCase().replace(/\s+/g, " ") : "");
  return entries.length >= 1 && entries.length <= 30 && new Set(labels).size === labels.length && entries.every(([name, field]) => /^[a-z][a-z0-9_]{0,39}$/.test(name) && plain(field) && only(field, ["type", "label"]) && ["text", "number", "date", "money"].includes(field.type) && cleanText(field.label, 100) && !BLANK.test(field.label));
}
var FITS = {
  text: (value) => cleanText(value, 2e3),
  number: (value) => typeof value === "number" && Number.isFinite(value) && Math.abs(value) <= 1e12,
  date: (value) => typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value) && !Number.isNaN(Date.parse(value)) && new Date(value).toISOString().startsWith(value),
  money: isMoney
};
function misfit(fields, details) {
  for (const [name, { type }] of Object.entries(fields)) if (!Object.hasOwn(details, name) || !FITS[type](details[name])) return name;
  return Object.keys(details).find((name) => !Object.hasOwn(fields, name)) ?? null;
}
var units = (amount) => {
  const [whole, part = ""] = amount.split(".");
  return BigInt(whole + part.padEnd(4, "0"));
};
var within = (sum, limit) => sum.currency === limit.currency && units(sum.amount) <= units(limit.amount);

// lib/exchange/commitment.ts
var COMMITMENT_TYPE = "emilia-commitment+jwt";
var KEY_PREFIX = "emilia-key=";
var MAX_HOLD_DAYS = 60;
var MAX_LENGTH = 16 * 1024;
var CLOCK_SKEW_SECONDS = 300;
var SAYS = Object.freeze({
  "order.place": "We place this order.",
  "order.change": "We change our order {of} to what is written here. If we signed two changes, the newer one counts.",
  "order.cancel": "We cancel our order {of}.",
  "quote.accept": "We accept your quote.",
  "return.request": "We ask to return these goods.",
  "supplier.bank_account.change": "Pay us into this bank account from now on. If we signed a newer one, the newer one counts.",
  "terms.agree": "We agree to the document with this fingerprint."
});
var COSTS_MONEY = ["order.place", "order.change", "quote.accept"];
var PEOPLE_ONLY = ["order.change", "supplier.bank_account.change", "terms.agree"];
var ABOUT_AN_ORDER = ["order.change", "order.cancel"];
var sentence = (action, of = "…") => SAYS[action].replace("{of}", () => of);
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
var linesFor = (key, records) => records.filter((record) => companyKeys([record]).some((line) => line.key === key));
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
var fingerprint = async (bytes) => `sha256:${[...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
async function signParts({ key, secret }, type, payload) {
  const text = [{ alg: "EdDSA", typ: type, kid: key }, payload].map((part) => toBase64url(utf8(JSON.stringify(part)))).join(".");
  const signer = await crypto.subtle.importKey("jwk", jwk(key, secret), "Ed25519", false, ["sign"]);
  return `${text}.${toBase64url(new Uint8Array(await crypto.subtle.sign("Ed25519", signer, utf8(text))))}`;
}
var minute = (seconds) => `${new Date(seconds * 1e3).toISOString().slice(0, 16).replace("T", " ")} UTC`;
var words = ({ iss, aud, iat, exp, action, job, of, total }) => `${iss} to ${aud}, number ${job}, signed ${minute(iat)}. ${sentence(action, of)} ${total ? `It may cost us at most ${total.amount} ${total.currency}. We will not change it or take it back before ${minute(exp)}. If you accept it by then, it binds us.` : `Check this signature before ${minute(exp)}. What we say here does not end then.`}`;
function flaw(p) {
  const { iss, aud, iat, exp, jti, says, action, job, of, fields, details, total, by, approved_by: approved, ...rest } = p;
  if (Object.keys(rest).length > 0) return Object.keys(rest)[0];
  if (typeof iss !== "string" || normalizeDomain(iss) !== iss) return "from";
  if (typeof aud !== "string" || normalizeDomain(aud) !== aud || aud === iss) return "to";
  if (typeof action !== "string" || !Object.hasOwn(SAYS, action)) return "action";
  if (!isJob(job)) return "job";
  if (ABOUT_AN_ORDER.includes(action) ? !isJob(of) : of !== void 0) return "of";
  if (!isFields(fields)) return "fields";
  if (!plain(details)) return "details";
  const wrong = misfit(fields, details);
  if (wrong !== null) return wrong;
  if (COSTS_MONEY.includes(action) ? !isMoney(total) || isZero(total) || !readsOneWay(total) : total !== void 0) return "total";
  const twice = Object.keys(details).find((name) => isMoney(details[name]) && !readsOneWay(details[name]));
  if (twice !== void 0) return twice;
  if (!plain(by) || !cleanText(by.person, 200) || !Object.keys(by).every((k) => ["person", "agent"].includes(k)) || Object.hasOwn(by, "agent") && !cleanText(by.agent, 200)) return "by";
  if (Object.hasOwn(by, "agent") && PEOPLE_ONLY.includes(action)) return "by";
  if (approved !== void 0 && !cleanText(approved, 200)) return "approved_by";
  if (!Number.isSafeInteger(iat) || !Number.isSafeInteger(exp) || iat < 0 || iat > 1e11 || exp <= iat || exp - iat > MAX_HOLD_DAYS * 86400) return "held until";
  if (typeof jti !== "string" || !/^[0-9a-f-]{36}$/.test(jti)) return "id";
  return says === words({ iss, aud, iat, exp, action, job, of, total }) ? null : "words";
}
async function signCommitment({ key, secret, from, to, action, job, of, fields, details, total, by, approvedBy, holdDays, now = Date.now }) {
  const iat = Math.floor(now() / 1e3);
  const base = {
    iss: normalizeDomain(from) ?? from,
    aud: normalizeDomain(to) ?? to,
    iat,
    exp: iat + Math.round(holdDays * 86400),
    jti: crypto.randomUUID(),
    action,
    job,
    ...of ? { of } : {},
    fields,
    details,
    ...total ? { total } : {},
    by,
    ...approvedBy ? { approved_by: approvedBy } : {}
  };
  const wrong = flaw(base);
  if (wrong !== "words") throw new Error(`This cannot be signed. Look at: ${wrong}`);
  const signed = await signParts({ key, secret }, COMMITMENT_TYPE, { ...base, says: words(base) });
  if (signed.length > MAX_LENGTH) throw new Error("This is too long to sign. Shorten the details.");
  return signed;
}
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
var joined = (text) => text.replace(/\s+/g, "");
var pieces = (text) => text.split(/\r?\n[ \t]*\r?\n/).map(joined).filter(Boolean);
var looksSigned = (text) => /^[\w-]+(\.[\w-]+){2}$/.test(text);
function signedText(value) {
  const [whole, [first = ""]] = [joined(value), pieces(value)];
  return !looksSigned(whole) && looksSigned(first) ? first : whole;
}
function parts(signed, most) {
  try {
    const pieces2 = signed.split(".");
    if (signed.length > most || pieces2.length !== 3) return null;
    const [header, payload] = pieces2.slice(0, 2).map((piece) => {
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(fromBase64url(piece));
      const value = JSON.parse(text);
      if (!plain(value) || JSON.stringify(value) !== text) throw new Error("written in another way");
      return value;
    });
    return { header, payload, body: pieces2.slice(0, 2).join("."), signature: fromBase64url(pieces2[2]) };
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
async function readCommitment(signed, { from, to, records, now = Date.now }) {
  const read = parts(signed, MAX_LENGTH);
  const { header, payload: p } = read ?? {};
  if (!read || JSON.stringify(header) !== JSON.stringify({ alg: "EdDSA", typ: COMMITMENT_TYPE, kid: header.kid }) || flaw(p)) return { ok: false, why: "not_readable" };
  if (p.iss !== normalizeDomain(from)) return { ok: false, why: "other_company" };
  const shown = companyKeys(records);
  if (shown.length === 0) return { ok: false, why: "no_key" };
  const lines = shown.filter(({ key }) => key === header.kid);
  if (lines.length === 0 || !await signedWith(header.kid, read)) return { ok: false, why: "not_signed" };
  const commitment = {
    from: p.iss,
    to: p.aud,
    action: p.action,
    job: p.job,
    of: p.of ?? null,
    fields: p.fields,
    details: p.details,
    total: p.total ?? null,
    by: p.by,
    approvedBy: p.approved_by ?? null,
    says: p.says,
    signedAt: p.iat * 1e3,
    heldUntil: p.exp * 1e3,
    key: header.kid
  };
  const refuse = (why) => ({ ok: false, why, commitment });
  if (to !== void 0 && p.aud !== normalizeDomain(to)) return refuse("not_for_you");
  const all = amounts(p.details);
  if (!lines.every(({ by, max, understood }) => understood && (!by || by === (p.by.agent ? "agents" : "people")) && (!max || p.total && [p.total, ...all].every((amount) => within(amount, max))))) return refuse("not_allowed");
  if (commitment.signedAt > now() + CLOCK_SKEW_SECONDS * 1e3) return refuse("from_the_future");
  if (commitment.heldUntil <= now()) return refuse("over");
  return { ok: true, commitment };
}
var proofFile = (signed, record) => `${signed}

${record}
`;
async function readRecord(file, { from, to, emiliaKey }) {
  const held = pieces(file);
  const read = parts(held.at(-1) ?? "", 4 * MAX_LENGTH);
  if (!read || held.length > 2 || read.header.typ !== "emilia-record+jwt" || read.header.alg !== "EdDSA" || !await signedWith(emiliaKey, read)) return null;
  const { from: company, commitment: inside, commitment_hash: hash, key_lines: lines, key_seen_at: seen, reported_at: accepted, typed_name: name, released_at: freed, sub } = read.payload;
  const signed = held.length === 2 ? held[0] : inside;
  if (!plain(company) || company.company !== normalizeDomain(from)) return null;
  if (typeof signed !== "string" || !Array.isArray(lines) || !lines.every((line) => typeof line === "string") || !Number.isSafeInteger(seen)) return null;
  if (held.length === 2 && hash !== await fingerprint(utf8(signed))) return null;
  const checked = await readCommitment(signed, { from, to, records: lines, now: () => seen * 1e3 });
  return checked.ok ? { commitment: checked.commitment, keySeenAt: seen * 1e3, accepted: name ? { at: accepted * 1e3, typedName: name, confirmation: sub, freedAt: freed ? freed * 1e3 : null } : null } : null;
}

// lib/exchange/details.ts
var AMOUNT2 = /^(0|[1-9][0-9]{0,11})(\.[0-9]{1,4})?$/;
var plain2 = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
var only2 = (value, keys) => Object.keys(value).length === keys.length && keys.every((k) => Object.hasOwn(value, k));
var isMoney2 = (value) => plain2(value) && only2(value, ["amount", "currency"]) && typeof value.amount === "string" && AMOUNT2.test(value.amount) && typeof value.currency === "string" && /^[A-Z]{3}$/.test(value.currency);
var isZero2 = ({ amount }) => /^[0.]+$/.test(amount);
function typedMoney(amount, currency) {
  const money = { amount: amount.trim().replaceAll(",", ""), currency: currency.trim().toUpperCase() };
  return /^(\d{1,3}(,\d{3})+|\d+)(\.\d{1,2})?$/.test(amount.trim()) && isMoney2(money) && !isZero2(money) ? money : null;
}
var amounts2 = (details) => Object.values(details).filter(isMoney2);
var units2 = (amount) => {
  const [whole, part = ""] = amount.split(".");
  return BigInt(whole + part.padEnd(4, "0"));
};
var within2 = (sum, limit) => sum.currency === limit.currency && units2(sum.amount) <= units2(limit.amount);

// lib/standing/domain-name.ts
var LABEL2 = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
function normalizeDomain2(value) {
  if (typeof value !== "string") return null;
  const domain = value.trim().toLowerCase().replace(/\.$/, "").replace(/^www\.(?=[^.]+\.)/, "");
  const labels = domain.split(".");
  if (domain.length < 4 || domain.length > 253 || labels.length < 2 || !labels.every((label) => LABEL2.test(label))) return null;
  return /^[0-9]+$/.test(labels.at(-1)) ? null : domain;
}
var recordHost2 = (domain) => `_emilia.${domain}`;

// lib/exchange/commitment.ts
var MAX_LENGTH2 = 16 * 1024;
var SAYS2 = Object.freeze({
  "order.place": "We place this order.",
  "order.change": "We change our order {of} to what is written here. If we signed two changes, the newer one counts.",
  "order.cancel": "We cancel our order {of}.",
  "quote.accept": "We accept your quote.",
  "return.request": "We ask to return these goods.",
  "supplier.bank_account.change": "Pay us into this bank account from now on. If we signed a newer one, the newer one counts.",
  "terms.agree": "We agree to the document with this fingerprint."
});
var toBase64url2 = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
function fromBase64url2(text) {
  const bytes = Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
  if (toBase64url2(bytes) !== text) throw new Error("not base64url");
  return bytes;
}
var WHY2 = Object.freeze({
  not_readable: "This is not a signed request, or it was changed on the way. Do not act on it.",
  other_company: "The company you typed did not sign this. Do not act on it. Call the company on a number you already have.",
  not_for_you: "This was signed for another company, not for yours. Do not act on it.",
  no_key: "The company does not show any key in its web domain, so nobody can tell whether this is real. Do not act on it. Call the company on a number you already have.",
  not_signed: "This was not signed with a key that the company shows now. It may be false, or the company may have replaced its key. Do not act on it. Call the company on a number you already have.",
  not_allowed: "The company says that this key may not be used for a request like this. Do not act on it. Call the company on a number you already have.",
  from_the_future: "This was signed later than the time on this computer. Check the clock, then try again.",
  over: "This has run out. Do not act on it. If the company still wants it, it has to sign a new one."
});

// lib/exchange/key-file.ts
var MIN_PASSPHRASE = 12;
var VERSION = "emilia-company-key-v1";
async function lock(passphrase, salt) {
  const typed = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase.normalize("NFKC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 6e5 }, typed, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
var cipher = (iv, company, key) => ({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(`${VERSION}
${company}
${key}`) });
async function sealKey({ company, key, secret, notes }, passphrase) {
  if (passphrase.length < MIN_PASSPHRASE) throw new Error(`Use at least ${MIN_PASSPHRASE} characters.`);
  const [salt, iv] = [crypto.getRandomValues(new Uint8Array(16)), crypto.getRandomValues(new Uint8Array(12))];
  const sealed = new Uint8Array(await crypto.subtle.encrypt(cipher(iv, company, key), await lock(passphrase, salt), new TextEncoder().encode(notes ? `${secret}
${notes}` : secret)));
  return `${JSON.stringify({ type: VERSION, note: `Signs requests in the name of ${company}. Keep it like a company stamp.`, company, key, salt: toBase64url2(salt), iv: toBase64url2(iv), sealed: toBase64url2(sealed) }, null, 2)}
`;
}
async function openKey(text, passphrase) {
  let file;
  try {
    file = JSON.parse(text);
  } catch {
  }
  if (file?.type !== VERSION) throw new Error("This is not a company key file.");
  try {
    const { company, key } = file;
    const [secret, notes] = new TextDecoder().decode(await crypto.subtle.decrypt(cipher(fromBase64url2(file.iv), company, key), await lock(passphrase, fromBase64url2(file.salt)), fromBase64url2(file.sealed))).split("\n");
    return { company, key, secret, ...notes && { notes } };
  } catch {
    throw new Error("This passphrase does not open that file.");
  }
}
export {
  ABOUT_AN_ORDER,
  COMMITMENT_TYPE,
  COSTS_MONEY,
  KEY_PREFIX,
  MAX_HOLD_DAYS,
  PEOPLE_ONLY,
  SAYS,
  WHY,
  amounts2 as amounts,
  companyKeys,
  fingerprint,
  fromBase64url,
  keyRecord,
  linesFor,
  looksSigned,
  minute,
  newCompanyKey,
  normalizeDomain2 as normalizeDomain,
  openKey,
  parts,
  proofFile,
  readCommitment,
  readRecord,
  recordHost2 as recordHost,
  sealKey,
  sentence,
  signCommitment,
  signParts,
  signedText,
  signedWith,
  toBase64url,
  typedMoney,
  within2 as within
};
