// SPDX-License-Identifier: Apache-2.0
import { discoveryMetadata } from '@/lib/discovery-metadata';
import type { Metadata } from 'next';
import Link from 'next/link';
import type { ReactNode } from 'react';
import SiteFooter from '@/components/SiteFooter';
import SiteNav from '@/components/SiteNav';
import { ACCOUNT_ROUNDS } from '@/lib/clearing/entry';
import { count, PLANS, usd } from '@/lib/clearing/plans';
import vectors from '@/tests/fixtures/clearing-vectors.json';
import Masthead from '@/components/home/Masthead';
import site from '@/components/home/site.module.css';
import css from './docs.module.css';

export const metadata: Metadata = discoveryMetadata({
  title: 'Clearinghouse for developers',
  description: 'Check an order with one call, put your orders in every night, let an AI agent place orders with a limit for each order, and check a signature without us.',
  alternates: { canonical: '/docs/clearinghouse' },
});

const SITE = 'https://www.emiliaprotocol.ai';
const SOURCE = 'https://github.com/emiliaprotocol/emilia-protocol/blob/main';

const Code = ({ label, children }: { label: string; children: string }) => <pre tabIndex={0} aria-label={label}><code>{children}</code></pre>;
function Table({ label, head, rows }: { label: string; head: string[]; rows: ReactNode[][] }) {
  return (
    <div className={css.wide} tabIndex={0} role="region" aria-label={label}>
      <table>
        <thead><tr>{head.map((name) => <th key={name} scope="col">{name}</th>)}</tr></thead>
        <tbody>{rows.map((row, i) => <tr key={i}>{row.map((cell, j) => <td key={j}>{cell}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}

const CURL = `curl -s ${SITE}/api/v1/clearing/check \\
  -H 'content-type: application/json' \\
  -d '{"company":"northwind.example","kind":"order",
       "number":"PO-1042","total":"18400.00","currency":"USD",
       "postcode":"02138"}'`;

const ANSWER = `{
  "company": "northwind.example",
  "keys": ["emilia-key=..."],
  "rule": null,
  "since": "2027-01-04T15:12:00.000Z",
  "has": { "order": true, "account": false },
  "address_since": "2015-03-02T00:00:00.000Z",
  "address_name": "northwind.example",
  "looks_like": [],
  "stands_for": null,
  "listed_fake": null,
  "notice": null,
  "entries": [{ "signed": "eyJhbGciOiJFZERTQSIs...", "taken_back": null,
    "put_in": "2027-01-04T15:12:05.000Z", "key_since": "2027-01-04T15:12:05.000Z" }],
  "take_backs": [],
  "verdict": {
    "says": "clears",
    "entry": { "company": "northwind.example", "kind": "order", "agent": null, "...": "..." },
    "addressOpen": false,
    "putIn": 1799075525000,
    "keySince": 1799075525000
  }
}`;

const PAY = `import { checkPayee } from './emilia-pay-check.mjs';

// The web address comes from your own supplier records,
// never from the invoice or the email with the bank details.
const answer = await checkPayee('ardenparts.example',
  { account: '000123456789', bank: '021000021' });

if (answer.pay) await sendTheMoney();
else await holdForAPerson(answer.why, answer.look);`;

const AIRWALLEX = `import { checkAirwallex } from './emilia-pay-check.mjs';

const answer = await checkAirwallex(supplier.webAddress, body);

if (answer.pay) {
  await fetch('https://api.airwallex.com/api/v1/beneficiaries/create', {
    method: 'POST', headers, body: JSON.stringify(body) });
} else {
  await holdForAPerson(answer.why, answer.look);
}`;

const AGENT = `import { placeOrder, tool } from './agent.mjs';

// Give "tool" to your model. When it calls place_order, run:
const result = await placeOrder({
  number: 'A-1001', total: '940.00', currency: 'USD',
  postcode: '02138', supplier: 'Arden Parts',
});
// result.ok is false when nothing was put in. Tell the model why,
// and do not send the order.`;

const [first, , bank] = vectors.fingerprints;

export default function ClearinghouseDocs() {
  return (
    <div className={css.page}>
      <SiteNav activePage="Clearinghouse" />
      <main>
        <div className={site.page}>
          <Masthead>
            <h1>Build on the clearinghouse</h1>
            <p className={site.lead}>Check orders from your own system, put yours in every night, and let your AI agents place orders, with a limit for each order that you set.</p>
          </Masthead>
        </div>
        <div className={css.main}>
        <p className={css.promise}>If it&rsquo;s really from you, it clears. If it doesn&rsquo;t clear, don&rsquo;t act on it.</p>
        <p className={css.note}>Northwind and Arden Parts are made-up companies.</p>
        <ul className={css.toc}>
          {[['check', 'Check an order'], ['nightly', 'Put orders in'], ['agents', 'AI agents'], ['without-us', 'Check without us'], ['errors', 'Errors'], ['limits', 'Limits'], ['plans', 'Plans']].map(([id, name]) => <li key={id}><a href={`#${id}`}>{name}</a></li>)}
        </ul>

        <h2 id="check">Check an order with one call</h2>
        <p>Send what stands on the order. No account and no key. Take the web address from your own records, not from the message.</p>
        <Code label="curl command that checks an order">{CURL}</Code>
        <p>The answer, shortened:</p>
        <Code label="Answer to the check">{ANSWER}</Code>
        <Table label="What the answer says" head={['verdict.says', 'Meaning', 'Do']} rows={[
          [<code key="c">clears</code>, 'The company signed this order.', <span key="d">Go on only when <code>looks_like</code> is empty, the dates are not new, and you took the web address from your own records. Anyone can join with an address of their own, even a thief.</span>],
          [<code key="c">does_not_clear</code>, 'The company has a key, and did not sign these facts.', 'Do not act on it. Call them on a number you already have.'],
          [<code key="c">taken_back</code>, 'The company canceled it, or with replaced: true, put another version in its place.', 'Do not act on it. If it was replaced, ask for the current version.'],
          [<code key="c">ran_out</code>, 'The company signed it, and the signature has run out.', 'Do not act on it. Ask them to put it in again.'],
          [<code key="c">nothing_in</code>, 'The company has a key but has put in nothing of this kind.', 'This says nothing about this one. Call them.'],
          [<code key="c">not_here</code>, 'The company shows no key in its web domain.', 'This does not say yes or no. Call them.'],
        ]} />
        <p>Treat an error or no answer as not cleared. When <code>addressOpen</code> is true, the company did not sign where the order goes, so check the address another way.</p>
        <p>The two dates are <code>address_since</code>, when the web address was first registered (<code>address_name</code> says which name that is, such as <code>acme.com</code> for <code>orders.acme.com</code>), and <code>since</code>, when the company joined the clearinghouse. If either is new, stop and look. So is a new <code>key_since</code> or, for bank details, a new <code>put_in</code>.</p>
        <p>Three fields speak about the web address, also when the company never joined. <code>listed_fake</code> means that an organization has published this address as a fake used in its name: do not ship or pay. It has <code>address</code>, <code>real</code>, <code>name</code>, <code>source</code>, <code>read</code> and <code>verify</code>. <code>stands_for</code> is a real address that this one looks like. Treat it as a reason to look twice, and only for an address without a track record. <code>notice</code> is there when this is an organization&rsquo;s own address and it has a notice about fakes, with <code>real</code>, <code>name</code>, <code>source</code>, <code>read</code>, <code>verify</code> and the number of <code>fakes</code>. Each is <code>null</code> when there is nothing to say.</p>
        <p>For bank details, send <code>{'{"company":"…","kind":"account","account":"…","bank":"…"}'}</code>. An IBAN needs no <code>bank</code>.</p>
        <p>This short form sends us the facts and takes our word for the answer. The script does not: it keeps the facts on your computer and checks the signature itself. We could still hide an entry or a take-back from it, but we could not make an entry up.</p>
        <Code label="Command that checks an order">{'node emilia-clearinghouse.mjs check northwind.example 1042 18400.00 USD 02138'}</Code>
        <p>It sends only fingerprints, reads the key from the company&rsquo;s own DNS, and ends with <code>0</code> when the order clears, <code>1</code> when it does not, and <code>2</code> when it could not find out or is not sure yet. Add <code>--json</code> for your program: it has <code>verdict</code>, <code>warnings</code> and <code>sure</code>.</p>
        <p>It is not sure yet when a signed order would clear but:</p>
        <ul>
          <li>an organization lists the web address as a fake, or the address looks like another, real one and has no track record,</li>
          <li>the company joined, or the key or bank account came in, less than 14 days ago,</li>
          <li>the web address was registered less than 90 days ago,</li>
          <li>another web address here looks like it, or the address itself is made to pass for another,</li>
          <li>the address is a name under another, such as <code>harvard.us.com</code>,</li>
          <li>the clock of your computer is more than a day off,</li>
          <li>or the order was signed without a ZIP or postal code.</li>
        </ul>
        <p><code>--allow-new</code> passes the first two, for a company that you confirmed another way. It does not pass the others.</p>

        <h2 id="nightly">Put your orders in every night</h2>
        <p>Download <a href="/emilia-clearinghouse.mjs" download>emilia-clearinghouse.mjs</a>. It is one file that needs Node 20 or newer and nothing else. Make your key file once, on your own computer:</p>
        <Code label="Commands that make a key file and put orders in">{`node emilia-clearinghouse.mjs key northwind.example
# add the line it shows to your web domain
node emilia-clearinghouse.mjs put orders.csv --key northwind.example-key.json`}</Code>
        <p>Your order file is a CSV with headings such as <code>PO number, Total, Currency, Ship to ZIP, Supplier</code>. Then run it every night:</p>
        <Code label="Cron line">{`30 1 * * * cd /srv/clearinghouse && EMILIA_KEY_PASSPHRASE="$(cat passphrase.txt)" node emilia-clearinghouse.mjs put /srv/exports/open-orders.csv --key northwind.example-key.json --take-back-missing >> clearinghouse.log 2>&1`}</Code>
        <ul>
          <li>It is safe to run again. Orders that still hold for 30 days or more are skipped. The rest are renewed.</li>
          <li>An order whose ZIP or postal code was added or removed is taken back in its old form and signed again.</li>
          <li><code>--take-back-missing</code> takes back orders that are no longer in the file. It does nothing if a row was refused, and stops if it would take back more than half, unless you add <code>--yes</code>. Give it every file of open orders at once.</li>
          <li>An order you took back or replaced stays out, even if a file still lists it that way. The script names those it left out. <code>--again</code> puts them back. A key for AI agents cannot.</li>
          <li>When an order number is in already with another total or ZIP, the old version still clears and the script says so. <code>--replace</code> takes the old version back in the same step, so either both happen or neither. When the new version was canceled or replaced before, such as a total that changes back, the old one stays, and the script says so and ends with <code>1</code>. With <code>--take-back-missing</code> that happens by itself.</li>
          <li>The script cannot read which orders a colleague put in with another key. When something in your file is left out, it does not take those back, because one of them may be the current version. It says so and ends with <code>1</code>.</li>
          <li>One key sees only the rows it signed, and rows put in after it first signed in. So it compares only with those.</li>
          <li>It ends with <code>0</code> when done, <code>1</code> when some rows were refused or left out, and <code>2</code> when not done. Watch for 1 and 2.</li>
          <li>Whoever has the key file and its passphrase can sign in your name. Let only that one user read them.</li>
        </ul>
        <p>Also: <code>account NUMBER BANK</code> puts your bank account in, <code>take-back 1042 18400.00 USD 02138</code> takes an order back, and <code>list</code> shows what is in. If the order is in without a ZIP too, all of that number and total ends, and the script names each. <code>take-back</code> also names other rows with the same order number that still clear, and ends with <code>2</code> when there are any.</p>
        <p>If you call the API yourself, send <code>placeless</code> with every order in <code>POST /entries</code>: its fingerprint without the ZIP or postal code, so with <code>null</code> in that place. That way a cancellation counts in both forms. To replace an old version, send its take-back, signed with <code>{'"replaced": true'}</code>, in <code>take_backs</code> of the same call. It ends only that one version. The old version has to hold still, or the answer is <code>out_of_date</code>. If one of the new entries was canceled or replaced before, nothing is done and <code>taken_back</code> names it.</p>
        <p><code>POST /entries</code> also takes <code>again</code>. Without <code>{'"again": true'}</code> an entry that was canceled or replaced before is skipped, also when it is to replace something. The answer is <code>{'{ kept, already, taken_back }'}</code>, where <code>taken_back</code> lists the places, counted from 0, of the entries skipped that way.</p>

        <h2 id="agents">Let an AI agent place orders, with a limit for each</h2>
        <p>Give your agents their own key, with a limit for each order. With <code>--key</code> naming your own key file, you can read what the agents put in.</p>
        <Code label="Command that makes a key for AI agents">{'node emilia-clearinghouse.mjs key northwind.example --agents --limit "5000 USD" --key northwind.example-key.json'}</Code>
        <p>The limit stands in your web domain, so whoever checks an order applies it, not only us:</p>
        <Code label="Line in the web domain for AI agents">{`_emilia.northwind.example  TXT  "${vectors.keys.agents.dns_value.replace(vectors.keys.agents.public, '<43 characters>')}"`}</Code>
        <ul>
          <li>An order over the limit, or in another currency, does not clear.</li>
          <li>This key can only put in orders that say an AI agent placed them. It cannot put in bank details, take anything back, or read your list.</li>
          <li>The limit is per order. An agent within it can still place many orders, to any address. So keep the limit low and look at your desk.</li>
          <li>Once an order is taken back, an agent cannot put it in again. A person has to.</li>
          <li>Your program holds the key file and the passphrase. The model never sees them.</li>
          <li>Your own key has to be in the clearinghouse first: run <code>put</code> once with it.</li>
        </ul>
        <p>The example <a href={`${SOURCE}/examples/clearinghouse/agent.mjs`}>agent.mjs</a> gives a model one tool:</p>
        <Code label="Example code for an AI agent">{AGENT}</Code>

        <h2 id="payments">Check a supplier&rsquo;s bank account before you pay</h2>
        <p>An approval, even with a passkey, shows that your company agreed to pay an account. It does not show whose account it is. This check asks whether the supplier itself signed that the account is its own.</p>
        <p>Download <a href="/emilia-pay-check.mjs">emilia-pay-check.mjs</a>. It is one file with nothing to install, for Node 20 or newer. Put it in your payment code, where an AI agent cannot skip it:</p>
        <Code label="Example code that checks a bank account before a payment">{PAY}</Code>
        <ul>
          <li><code>pay</code> is true only when everything is sure. An error, no answer within 30 seconds or a supplier that is not here is a no.</li>
          <li>A company, key or bank account that came in less than 14 days ago is a no too. So is a web address that is less than 90 days old, where its registry tells us the date. Call the supplier on a number you already had, then pass <code>{'{ allowNew: true }'}</code> for that one payment.</li>
          <li>It looks up the supplier&rsquo;s key in DNS itself, so we cannot make up a signature. The rest is our word: when something came in, that nothing was taken back, how old a web address is, and which names look alike.</li>
          <li>The supplier signs the account number and the bank&rsquo;s code, not the country. Compare the country with your own records.</li>
          <li>We receive a fingerprint of the account, not the number. There are few enough account numbers that someone with the fingerprint could try them, so we treat it as private.</li>
          <li>Check again right before each payment. A supplier can take an account back at any time.</li>
        </ul>
        <h3 id="airwallex">With Airwallex</h3>
        <p><code>checkAirwallex</code> reads the account out of the request that adds a beneficiary. Check the same <code>body</code> that you send:</p>
        <Code label="Example code that checks an Airwallex beneficiary">{AIRWALLEX}</Code>
        <p>Every routing number, sort code and SWIFT code beside an account number has to clear. The supplier signs an IBAN by itself, because an IBAN already names the bank. A SWIFT code beside an IBAN is only compared by country, and by bank where the IBAN spells the bank in letters.</p>
        <p>A name in the request that the check does not know is a no. So are a bank in between, a branch, a wallet, a card and a country that needs two routing codes.</p>
        <p>This is written from Airwallex&rsquo;s public documentation and not yet tried with a live Airwallex account. EMILIA is not connected to Airwallex.</p>

        <h2 id="without-us">Check a signature without us</h2>
        <p>Everything a checker needs is the company&rsquo;s DNS, what the company signed, and the facts on the order. Here is each part.</p>

        <h3>1. The line in the web domain</h3>
        <p>TXT records at <code>_emilia.&lt;web address&gt;</code>. One line for each key, 20 at most:</p>
        <Code label="Format of the line">{'emilia-key=<Ed25519 public key, base64url, 43 characters>[;by=people|agents][;max=<amount><currency>]'}</Code>
        <ul>
          <li><code>by=agents</code> only allows entries with an <code>agent</code> name, and <code>by=people</code> only entries without one.</li>
          <li><code>max</code> only allows orders within that amount, in that currency.</li>
          <li>Refuse a key whose line says anything you do not understand. It may be a limit.</li>
          <li>A line <code>emilia-orders=all</code> says that only signed orders count.</li>
        </ul>

        <h3>2. The fingerprint</h3>
        <p>32 bytes, written as base64url without padding. All JSON has no spaces and is UTF-8. For an order it is SHA-256 of:</p>
        <Code label="What is fingerprinted for an order">{'["emilia-entry-v1", company, "order", number, amount, currency, postcode or null]'}</Code>
        <p>There are few enough bank accounts to try them all, so each try is made slow. For a bank account it is PBKDF2 with SHA-256 and {count(ACCOUNT_ROUNDS)} rounds:</p>
        <Code label="What is fingerprinted for a bank account">{`password  [account, bank or null]
salt      ["emilia-entry-v1", company, "account"]`}</Code>
        <Table label="How each value is written first" head={['Value', 'Written like this']} rows={[
          ['number', 'Unicode NFKC, capitals, with spaces, dashes and . _ / \\ # : , ( ) removed. Only A to Z and 0 to 9 may be left. Then drop a leading PO or PURCHASEORDER (and NUMBER, NUM, NO or NR) when digits follow. A number made only of digits loses its leading zeros.'],
          ['amount', 'Digits and one point, no commas. Zeros at the end of the decimals go, and then a bare point: 18400.00 is 18400, 250.50 is 250.5.'],
          ['postcode', 'A US ZIP+4 keeps its first five digits. Otherwise cleaned like the number, 3 to 12 characters. null when not given.'],
          ['account', 'Cleaned like the number, 4 to 34 characters. An IBAN must pass its check digits, and then bank is null.'],
          ['bank', 'Routing number, sort code or SWIFT code, cleaned the same way, 5 to 12 characters.'],
        ]} />
        <p>A company may sign an order without the ZIP or postal code. So when you have one, look for both fingerprints.</p>

        <h3>3. What the company signed</h3>
        <p>A JWS in compact form (RFC 7515) with Ed25519. The header is exactly <code>alg</code>, <code>typ</code>, <code>kid</code> in that order, and <code>kid</code> is the public key from the DNS line. Header and payload are written as JSON.stringify writes them; refuse any other writing.</p>
        <Code label="Header of an entry">{JSON.stringify(vectors.entry.header)}</Code>
        <Code label="Payload of an entry">{JSON.stringify(vectors.entry.payload, null, 2)}</Code>
        <Table label="The payload" head={['Name', 'What it is']} rows={[
          [<code key="n">iss</code>, 'The company’s web address.'],
          [<code key="n">iat, exp</code>, 'Signed at and holds until, in seconds since 1970. At most 180 days apart for an order, 400 for bank details.'],
          [<code key="n">kind</code>, <span key="v"><code>order</code> or <code>account</code>.</span>],
          [<code key="n">print</code>, 'The fingerprint.'],
          [<code key="n">agent</code>, 'Only when an AI agent placed an order. Its name.'],
          [<code key="n">says</code>, <span key="v">The same in words. It must be exactly <code>{'<iss>, signed <YYYY-MM-DD HH:MM> UTC. <sentence> This holds until <YYYY-MM-DD HH:MM> UTC, unless we take it back before.'}</code> with the sentence <code>We placed the order that has this fingerprint.</code> or <code>We take payments in the bank account that has this fingerprint.</code></span>],
        ]} />
        <p>Nothing else may be in the payload. The type is <code>emilia-entry+jwt</code>. A take-back has the type <code>emilia-take-back+jwt</code> and the payload <code>{'{iss, iat, kind, print}'}</code>. That cancels. With <code>{'"replaced": true'}</code> at the end, for an order only, another version took its place.</p>

        <h3>4. Deciding</h3>
        <ol>
          <li>Read the DNS lines yourself.</li>
          <li>Ask for both fingerprints of an order: with its ZIP and without. You get <code>entries</code> and <code>take_backs</code>.</li>
          <li>For each entry: the signature holds with a key in the DNS now, <code>iss</code> is the company you asked about, <code>kind</code> and <code>print</code> match your facts, every line for that key allows it, and <code>iat</code> is not more than 5 minutes ahead.</li>
          <li>A take-back signed at or after the entry ends it: a cancellation of either form, or a <code>replaced</code> one with the same fingerprint as the entry. Count a take-back even when the key that signed it is gone from DNS: all it can do is turn a yes into a no. After a take-back that applies to it, an entry from an AI agent does not count at all, whatever its date. If an entry comes with a take-back that you cannot read, do not count it.</li>
          <li>One such entry with <code>exp</code> still to come: it clears.</li>
          <li>Otherwise, the first that fits: there is a take-back of either form, <code>taken_back</code>, and it was replaced if the last one says so. An entry only ran out, <code>ran_out</code>. No key line, <code>not_here</code>. The line <code>emilia-orders=all</code> (for orders) or bank accounts that hold now (for accounts), <code>does_not_clear</code>. Nothing of this kind holds now, <code>nothing_in</code>. Else <code>does_not_clear</code>.</li>
        </ol>

        <h3>Test values</h3>
        <p>Made from a fixed test key that anyone can use. Never put it in a web domain. All values, the take-back and {vectors.cases.length} cases with their answers are in <a href={`${SOURCE}/tests/fixtures/clearing-vectors.json`}>clearing-vectors.json</a>.</p>
        <Table label="Test values for one order" head={['', 'Value']} rows={[
          ['Company', <code key="v">{vectors.company}</code>],
          ['DNS line', <code key="v">{vectors.keys.people.dns_value}</code>],
          ['Typed', <code key="v">{`${first.written.number}, ${first.written.total} ${first.written.currency}, ${first.written.postcode}`}</code>],
          ['Fingerprinted text', <code key="v">{first.text}</code>],
          ['Fingerprint', <code key="v">{first.fingerprint}</code>],
          ['Signed entry', <code key="v">{vectors.entry.signed}</code>],
          ['Bank account typed', <code key="v">{bank.written.account}</code>],
          ['Its salt', <code key="v">{bank.salt}</code>],
          ['Its password', <code key="v">{bank.text}</code>],
          ['Its fingerprint', <code key="v">{bank.fingerprint}</code>],
        ]} />

        <h2 id="errors">Errors</h2>
        <p>Every error is JSON with <code>status</code>, <code>detail</code> in plain words, and a <code>type</code> that ends in the code below.</p>
        <Table label="Error codes" head={['Code', 'Status', 'What to do']} rows={[
          ['invalid_domain', '400', 'Send a web address such as acme.com.'],
          ['invalid_request, invalid_json', '400', 'Read detail. Nothing from that call was kept.'],
          ['not_signed_in', '401', 'Check that the key line is in the DNS now and that your clock is right.'],
          ['not_joined', '409', 'Join first. The script does this for you.'],
          ['not_here', '409', 'The company is not in the clearinghouse, so a report cannot be passed on. Call them.'],
          ['plan_full', '409', 'Take some back, or move to the business plan.'],
          ['too_many_requests', '429', 'Wait a minute and try again.'],
          ['too_many_reports', '429', 'Call the company on a number you already have.'],
          ['temporarily_unavailable', '503', 'Try again. This is not an answer about the order.'],
        ]} />

        <h2 id="limits">Limits</h2>
        <Table label="Limits" head={['What', 'Limit']} rows={[
          ['Checks, from one network address', '60 a minute'],
          ['Signed calls', '120 a minute for one company'],
          ['Entries or take-backs in one call', '200'],
          ['How long one signature holds', '180 days for an order, 400 for bank details'],
          ['A signed call', 'Good for 2 minutes, for one path and body'],
          ['One signed entry', '2,048 characters'],
          ['One order file for the script', '5,000 rows. Give several files for more.'],
        ]} />

        <h2 id="plans">Plans</h2>
        <p>Checking is always free and needs no account.</p>
        <Table label="Plans" head={['Plan', 'Price', 'What you can keep open']} rows={[
          [PLANS.free.name, 'No charge', `${PLANS.free.openOrders} orders and ${PLANS.free.bankAccounts} bank accounts`],
          [PLANS.business.name, `${usd(PLANS.business.monthlyUsd)} a month`, `Up to ${count(PLANS.business.openOrders)} orders`],
          [PLANS.enterprise.name, 'By agreement', 'By agreement'],
        ]} />
        <p><Link href="/check">Check an order in your browser</Link></p>
        </div>
      </main>
      <SiteFooter />
    </div>
  );
}
