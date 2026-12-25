// SPDX-License-Identifier: Apache-2.0
/**
 * The check before a payment: did this supplier itself sign that this is its
 * bank account? For a payment system or an AI agent that pays bills. The payer's
 * own approval says that the payer agreed. It does not say whose account it is.
 *
 * It says pay only when everything is sure. An error, no answer or anything new
 * is a no. scripts/build-clearinghouse.mjs makes public/emilia-pay-check.mjs
 * from this file: one file, nothing to install.
 */
import { normalizeDomain } from '../standing/domain-name.js';
import { lastFour, look, place, SERVER, shown, Stop } from './ask.js';
import { accountFacts, type AccountFacts } from './entry.js';
import type { Verdict } from './verdict.js';

export interface BankAccount { /** Account number or IBAN. */ account: string; /** Routing number, sort code or SWIFT code. An IBAN needs none. */ bank?: string }
export interface PayAnswer {
  /** Send the money only when this is true. */
  pay: boolean;
  /** What the check found, or "unknown" when it could not find out. */
  says: Verdict['says'] | 'unknown';
  /** The same in words, for the person who looks into it. It holds only the last four characters of the account. */
  why: string;
  /** What to look into first. */
  look: string[];
}
export interface Options {
  /** Pass what is only new. Set it for one payment, after you called the supplier on a number you already had. */
  allowNew?: boolean;
  server?: string;
}

const no = (why: string): PayAnswer => ({ pay: false, says: 'unknown', why, look: [] });
/** A payment does not wait longer than this for an answer. */
const LONGEST = 30_000;

/** Letters, digits, spaces and hyphens. We read past anything else, and a bank may not. */
const PLAIN = /^[A-Za-z0-9 -]+$/;
const bare = (code: string) => code.toUpperCase().replace(/[ -]/g, '');
const SWIFT = /^[A-Z]{4}([A-Z]{2})[A-Z0-9]{2}(?:[A-Z0-9]{3})?$/;
const countryOf = (swift: string) => SWIFT.exec(bare(swift))?.[1] ?? null;
/** The supplier signs an IBAN alone. A SWIFT code beside it has to name the same country, and the same bank where the IBAN spells it out. */
const goesWith = (swift: string, iban: string) =>
  countryOf(swift) === iban.slice(0, 2) && (!/^[A-Z]{4}/.test(iban.slice(4)) || bare(swift).startsWith(iban.slice(4, 8)));

function read(given: BankAccount): AccountFacts {
  const { account, bank } = given ?? {};
  if (typeof account !== 'string' || !PLAIN.test(account)) throw new Stop('The account number cannot be read. Write it with letters and digits only.');
  if (bank !== undefined && (typeof bank !== 'string' || !PLAIN.test(bank))) throw new Stop('The routing number, sort code or SWIFT code cannot be read. Write it with letters and digits only.');
  const facts = accountFacts(account, bank);
  if ('wrong' in facts) throw new Stop(facts.wrong === 'bank' ? 'The routing number, sort code or SWIFT code is missing or cannot be read.' : 'The account number cannot be read.');
  if (facts.bank === null && bank !== undefined && !goesWith(bank, facts.account)) throw new Stop('The code beside this IBAN belongs to another bank or country, so it is not plain where the money goes.');
  return facts;
}

async function ask(company: string, given: BankAccount | BankAccount[], options: Options | null | undefined): Promise<PayAnswer> {
  try {
    // Only what the caller says here counts, never a setting of the computer it runs on.
    const { allowNew, server } = options ?? {};
    const at = place(server ?? SERVER, true);
    const from = normalizeDomain(typeof company === 'string' ? company : '');
    if (!from) throw new Stop('Give the supplier\'s web address, from your own records.');
    const accounts = (Array.isArray(given) ? given : [given]).map(read);
    if (accounts.length === 0) throw new Stop('There is no bank account to check.');
    const found = new Set<string>();
    let answer: PayAnswer | null = null;
    for (const each of accounts) {
      const { verdict, sure, words, warnings } = await look(at, from, each, `the bank account ${lastFour(each.account)}`, allowNew === true);
      for (const { text } of warnings) found.add(text);
      answer = { pay: sure, says: verdict.says, why: words.join(' '), look: [...found] };
      if (!sure) break;
    }
    return answer!;
  } catch (error) {
    return no(`${error instanceof Stop ? error.message : 'We could not find out.'} Do not pay until it clears.`);
  }
}

/** `company` is the supplier's web address from your own records, never from the invoice or the email that brought the account. */
export async function checkPayee(company: string, given: BankAccount | BankAccount[], options?: Options | null): Promise<PayAnswer> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<PayAnswer>((resolve) => { timer = setTimeout(() => resolve(no('No answer came in time. Do not pay until it clears.')), LONGEST); });
  try { return await Promise.race([ask(company, given, options), late]); } finally { clearTimeout(timer); }
}

// --- Airwallex ----------------------------------------------------------------

/**
 * Every name that may stand in a request to add a beneficiary, as Airwallex
 * documents it, without the ones that can send the money somewhere the supplier
 * did not sign: another kind of account, a bank in between, a branch, a saved account.
 */
const KNOWN = {
  request: ['beneficiary', 'nickname', 'payer_entity_type', 'sca_exemptible', 'transfer_methods', 'transfer_reason'],
  beneficiary: ['additional_info', 'address', 'bank_details', 'company_name', 'date_of_birth', 'entity_type', 'first_name', 'last_name', 'type'],
  more: ['business_area', 'business_phone_number', 'business_registration_number', 'external_identifier', 'legal_rep_first_name_in_chinese', 'legal_rep_id_number', 'legal_rep_last_name_in_chinese',
    'legal_rep_mobile_number', 'personal_email', 'personal_first_name_in_chinese', 'personal_id_number', 'personal_id_type', 'personal_last_name_in_chinese', 'personal_mobile_number'],
  address: ['city', 'country_code', 'postcode', 'state', 'street_address'],
  bank: ['account_currency', 'account_name', 'account_name_alias', 'account_number', 'account_routing_type1', 'account_routing_value1', 'bank_account_category', 'bank_country_code',
    'bank_name', 'bank_state', 'bank_street_address', 'iban', 'local_clearing_system', 'swift_code'],
};
/** Routing codes that belong to one country. The supplier's signature holds the code and not its kind. */
const ROUTING: [type: string, country: string, form: RegExp][] = [['aba', 'US', /^\d{9}$/], ['sort_code', 'GB', /^\d{6}$/], ['bsb', 'AU', /^\d{6}$/]];

/** Null and a missing name are the same. Anything else that we do not know is not ours to pass over. */
function part(value: any, known: string[]): Record<string, any> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Stop('This is not a request to add a bank account. Send the whole beneficiary, not only its id.');
  const filled = Object.entries(value).filter(([, each]) => each !== null);
  const other = filled.find(([name]) => !known.includes(name));
  if (other) throw new Stop(`This has "${shown(other[0]).slice(0, 60)}" in it, and this check cannot tell what that does to the money.`);
  return Object.assign(Object.create(null), Object.fromEntries(filled));
}

/**
 * The account in what you are about to send to Airwallex to add a beneficiary.
 * Each code in it has to clear. Throws when it is not plain where the money goes.
 */
export function fromAirwallex(body: any): BankAccount[] {
  const request = part(body, KNOWN.request);
  const to = part(request.beneficiary, KNOWN.beneficiary);
  if (to.additional_info !== undefined) part(to.additional_info, KNOWN.more);
  if (to.address !== undefined) part(to.address, KNOWN.address);
  if (to.type !== undefined && to.type !== 'BANK_ACCOUNT') throw new Stop('This is not a bank account, and only bank accounts can be checked.');
  const bank = part(to.bank_details, KNOWN.bank);
  for (const [name, value] of Object.entries(bank)) if (typeof value !== 'string' || !value.trim()) throw new Stop(`"${name}" has to be text, in quotes, and not empty.`);
  const ways = request.transfer_methods;
  if (!Array.isArray(ways) || !ways.length || !ways.every((way) => way === 'LOCAL' || way === 'SWIFT')) throw new Stop('Say whether this goes as LOCAL or SWIFT, in transfer_methods.');
  const { iban, account_number: number, account_routing_type1: type, account_routing_value1: code, swift_code: swift, bank_country_code: country } = bank as Record<string, string | undefined>;
  if (!country || !/^[A-Z]{2}$/.test(country)) throw new Stop('There is no country in bank_country_code, written like US or GB.');
  if (iban && number) throw new Stop('This has an IBAN and an account number, so it is not plain where the money goes.');
  const account = iban ?? number;
  if (!account) throw new Stop('There is no account number in this.');
  if (swift && countryOf(swift) !== country) throw new Stop('The SWIFT code is not for a bank in the country that this names.');

  const facts = accountFacts(account, code ?? swift);
  if (!('wrong' in facts) && facts.bank === null) {
    if (type || code) throw new Stop('This has a routing code beside an IBAN, so it is not plain where the money goes.');
    if (facts.account.slice(0, 2) !== country) throw new Stop('The IBAN is not from the country that this names.');
    return [{ account, ...(swift ? { bank: swift } : {}) }];
  }
  if (iban) throw new Stop('The IBAN cannot be read.');
  if (Boolean(type) !== Boolean(code)) throw new Stop('A routing code needs both its type and its value.');
  if (ways.includes('LOCAL') && !code) throw new Stop('There is no routing number or sort code in this.');
  if (ways.includes('SWIFT') && !swift) throw new Stop('There is no SWIFT code in this.');
  if (code && ROUTING.some(([kind, home, form]) => (type === kind) !== (country === home) || (type === kind && !form.test(bare(code))))) throw new Stop('The kind of routing code, the code and the country do not go together.');
  return [...new Set([code, swift])].filter((each) => each !== undefined).map((each) => ({ account, bank: each }));
}

/** Run this on the very body that you then send to Airwallex, and send it only when `pay` is true. */
export async function checkAirwallex(company: string, body: unknown, options?: Options | null): Promise<PayAnswer> {
  try {
    // We read what will be sent, not the object that makes it.
    const sent = JSON.stringify(body);
    const answer = await checkPayee(company, fromAirwallex(JSON.parse(sent)), options);
    return JSON.stringify(body) === sent ? answer : no('The request was changed while we checked it. Do not send it. Check it again.');
  } catch (error) {
    return no(`${error instanceof Stop ? error.message : 'This cannot be read.'} Do not pay.`);
  }
}
