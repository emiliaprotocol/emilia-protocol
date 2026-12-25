// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from 'next';
import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import { DomainLine, EXAMPLE_KEY } from '@/components/home/parts';
import Closing from '@/components/home/Closing';
import Masthead from '@/components/home/Masthead';
import css from '@/components/home/site.module.css';
import { PLANS, usd } from '@/lib/clearing/plans';

const TITLE = 'For AI agents | EMILIA Clearinghouse';
const DESCRIPTION =
  'Give your AI agent its own key with a spending limit in your web domain. Sellers check an order from an agent with one HTTP call.';

export const metadata: Metadata = {
  title: TITLE,
  description: DESCRIPTION,
  alternates: { canonical: '/clearinghouse/ai-agents' },
  openGraph: { title: TITLE, description: DESCRIPTION, url: 'https://www.emiliaprotocol.ai/clearinghouse/ai-agents', type: 'website', images: ['/clearinghouse/opengraph-image'] },
  twitter: { card: 'summary_large_image', title: TITLE, description: DESCRIPTION, images: ['/twitter-image'] },
};

const ORDER_CALL = `curl https://www.emiliaprotocol.ai/api/v1/clearing/check \\
  -H 'content-type: application/json' \\
  -d '{"company": "northwind.example",
       "kind": "order",
       "number": "1042",
       "total": "4800.00",
       "currency": "USD",
       "postcode": "02138"}'`;

const ACCOUNT_CALL = `{"company": "arden.example",
 "kind": "account",
 "account": "000123456789",
 "bank": "011000015"}`;

const PAY_CALL = `const answer = await checkPayee(
  'arden.example',
  { account: '000123456789',
    bank: '011000015' });

if (answer.pay) await sendTheMoney();
else await holdForAPerson(answer.why);`;

const VERDICTS: [string, string][] = [
  ['clears', 'The company signed exactly this. Look at addressOpen: true means it did not say where the order goes.'],
  ['does_not_clear', 'The company is here and did not sign this. Do not ship or pay.'],
  ['nothing_in', 'The company is here but has put in nothing of this kind. There is nothing to rely on.'],
  ['ran_out', 'The company signed this, and the signature has run out. Do not ship or pay.'],
  ['taken_back', 'The company canceled this, or changed it since. Do not ship or pay.'],
  ['not_here', 'The company is not in the clearinghouse. There is nothing to rely on.'],
];

export default function ForAiAgentsPage(): React.ReactElement {
  return (
    <div>
      <SiteNav activePage="Clearinghouse" />
      <main className={css.page}>
        <Masthead address="arden.example">
          <h1><span>Let an agent buy, </span><span>with a limit sellers can see</span></h1>
          <p className={css.lead}>A seller cannot tell which software is allowed to order in your name, or how much. Put that in your own web domain, where any seller can check it.</p>
        </Masthead>

        <section className={`${css.section} ${css.sheet}`} aria-labelledby="buyers-title">
          <div className={`${css.wrap} ${css.two}`}>
            <div>
              <h2 id="buyers-title">If your agents place orders</h2>
              <ol className={css.steps}>
                <li>Make a separate key for the agent.</li>
                <li>Add its line to your web domain, with <code>by=agents</code> and the most one order may cost.</li>
                <li>Have the agent sign each order it places with that key, and put it in the clearinghouse.</li>
              </ol>
              <p>An order above the limit does not clear, at any supplier. An agent&rsquo;s key cannot add bank details or manage your desk.</p>
              <p>A tricked agent can still place many orders under the limit, to any address. Keep the limit low and look at your desk.</p>
              <p>To stop an agent, delete its line. Once the change has spread, which can take a day, nothing signed with that key clears any more.</p>
              <p className={css.small}>{PLANS.free.name} up to {PLANS.free.openOrders} open orders. {PLANS.business.name} is {usd(PLANS.business.monthlyUsd)} a month. <a href="/clearinghouse/pricing">See pricing</a>.</p>
            </div>
            <div className={css.thing}>
              <DomainLine company="northwind.example" value={`emilia-key=${EXAMPLE_KEY};by=agents;max=5000USD`} />
              <p className={css.small}>This agent can place orders up to 5,000 USD each. The limit is for one order, not a total for the month.</p>
            </div>
          </div>
        </section>

        <section className={css.section} aria-labelledby="sellers-title">
          <div className={`${css.wrap} ${css.two}`}>
            <div>
              <h2 id="sellers-title">If agents send you orders</h2>
              <p>Check before you ship, with one call. No account and no key. Send what stands on the order, and take the company&rsquo;s web address from your customer records.</p>
              <p>Act only on <code>clears</code>, for a web address you took from your own records, and look twice at a new company or key. Treat an error or no answer as a no.</p>
              <ul className={css.limits}>
                {VERDICTS.map(([says, meaning]) => <li key={says}><code>{says}</code><br />{meaning}</li>)}
              </ul>
            </div>
            <div className={css.thing}>
              <h3>Check an order</h3>
              <pre className={css.code} tabIndex={0} aria-label="Example request that checks an order"><code>{ORDER_CALL}</code></pre>
              <p className={css.small}>Part of the answer. <code>agent</code> is the name of the AI agent that placed the order, or null.</p>
              <pre className={css.code} tabIndex={0} aria-label="Example answer"><code>{`{"company": "northwind.example",
 "verdict": {
   "says": "clears",
   "entry": {"agent": "buying-agent", ...},
   "addressOpen": false
 }, ...}`}</code></pre>
              <h3>Check a bank account</h3>
              <p className={css.small}>Same address, with this body. Leave <code>bank</code> out for an IBAN.</p>
              <pre className={css.code} tabIndex={0} aria-label="Example request body that checks a bank account"><code>{ACCOUNT_CALL}</code></pre>
              <p><a href="/docs/clearinghouse">Developer docs</a></p>
            </div>
          </div>
        </section>

        <section className={`${css.section} ${css.sheet}`} aria-labelledby="payers-title">
          <div className={`${css.wrap} ${css.two}`}>
            <div>
              <h2 id="payers-title">If your agents pay bills</h2>
              <p>Your own approval shows that you agreed to pay an account. It does not show whose account it is. A thief who changes the bank details on an invoice gets a real approval for the wrong account.</p>
              <p>Ask the supplier&rsquo;s own signature before the money goes. If the supplier signed that account, it clears. If not, your payment code holds the payment for a person.</p>
              <p>It works in front of any payment provider. Your supplier has to be in the clearinghouse. Until it is, the answer is no, and you call it on a number you already have.</p>
              <p><a href="/docs/clearinghouse#payments">Add it to your payment code</a></p>
            </div>
            <div className={css.thing}>
              <h3>In your payment code</h3>
              <pre className={css.code} tabIndex={0} aria-label="Example code that checks a bank account before a payment"><code>{PAY_CALL}</code></pre>
              <p className={css.small}>One file, nothing to install. It says pay only when everything is sure.</p>
            </div>
          </div>
        </section>

        <Closing title={<>If it&rsquo;s really from you, it clears</>} address="arden.example">
          <p className={css.lead}>A clear means the company signed that order as its own. It does not mean the company will pay or that goods will arrive.</p>
          <div className={css.actions}>
            <a className={css.primary} href="/join">Protect your name</a>
            <a className={css.secondary} href="/clearinghouse/how-it-works">See how it works</a>
          </div>
        </Closing>
      </main>
      <SiteFooter />
    </div>
  );
}
