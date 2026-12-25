// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from 'next';
import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import Masthead from '@/components/home/Masthead';
import css from '@/components/home/site.module.css';
import { count, PLANS, usd } from '@/lib/clearing/plans';

const TITLE = 'Pricing | EMILIA Clearinghouse';
const DESCRIPTION =
  `Checking is free for everyone, always. Protect your name free up to ${PLANS.free.openOrders} open orders. ${PLANS.business.name} is ${usd(PLANS.business.monthlyUsd)} a month.`;

export const metadata: Metadata = {
  title: TITLE,
  description: DESCRIPTION,
  alternates: { canonical: '/clearinghouse/pricing' },
  openGraph: { title: TITLE, description: DESCRIPTION, url: 'https://www.emiliaprotocol.ai/clearinghouse/pricing', type: 'website', images: ['/clearinghouse/opengraph-image'] },
  twitter: { card: 'summary_large_image', title: TITLE, description: DESCRIPTION, images: ['/twitter-image'] },
};

const { free, business, enterprise } = PLANS;
const no = <span className={css.none}>Not included</span>;
// The service holds the free plan to its numbers and nothing else, so the script and agents work there too.
const within = `Within ${count(free.openOrders)} orders`;

const ROWS: [string, React.ReactNode, React.ReactNode, React.ReactNode][] = [
  ['Price', usd(free.monthlyUsd), `${usd(business.monthlyUsd)} a month`, 'By agreement'],
  ['Open orders', `Up to ${count(free.openOrders)}`, `Up to ${count(business.openOrders)}`, 'By agreement'],
  ['Bank accounts', `Up to ${count(free.bankAccounts)}`, `Up to ${count(business.bankAccounts)}`, 'By agreement'],
  ['Badge', 'Included', 'Included', 'Included'],
  ['Reports when your name is misused', 'Included', 'Included', 'Included'],
  ['Nightly upload', within, 'Included', 'Included'],
  ['AI agents with limits', within, 'Included', 'Included'],
  ['Many web addresses under one agreement', no, no, 'Included'],
  ['Connection to your order system', no, no, 'Included'],
  ['Support terms', no, no, 'Included'],
];

export default function PricingPage(): React.ReactElement {
  return (
    <div>
      <SiteNav activePage="Clearinghouse" />
      <main className={css.page}>
        <Masthead>
          <h1><span>Checking is free. </span><span>Protecting your name starts free.</span></h1>
          <p className={css.lead}>You pay when you need to keep more than {count(free.openOrders)} orders or {count(free.bankAccounts)} bank accounts in at once.</p>
        </Masthead>

        <div className={css.wrap}>
          <div className={css.free}>
            <p>Checking: free for everyone, always.</p>
            <p>No account. No limit on how many suppliers check you.</p>
          </div>

          <table className={css.plans} role="table">
            <caption>An open order is one that is in the clearinghouse and still holds.</caption>
            <thead role="rowgroup">
              <tr role="row">
                <td role="cell" />
                <th scope="col" role="columnheader">{free.name}</th>
                <th scope="col" role="columnheader">{business.name}</th>
                <th scope="col" role="columnheader">{enterprise.name}</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              {ROWS.map(([label, a, b, c]) => (
                <tr key={label} role="row">
                  <th scope="row" role="rowheader">{label}</th>
                  <td role="cell">{a}</td>
                  <td role="cell">{b}</td>
                  <td role="cell">{c}</td>
                </tr>
              ))}
            </tbody>
            <tfoot role="rowgroup">
              <tr role="row">
                <th scope="row" role="rowheader">Start</th>
                <td role="cell"><a className={css.primary} href="/join">Protect your name</a></td>
                <td role="cell"><a className={css.secondary} href="/join">Start free</a></td>
                <td role="cell"><a className={css.secondary} href="/contact">Contact us</a></td>
              </tr>
            </tfoot>
          </table>
        </div>

        <section className={css.section} aria-labelledby="how-pay-title">
          <div className={`${css.wrap} ${css.two}`}>
            <div>
              <h2 id="how-pay-title">How paying works</h2>
              <p>Everyone starts on {free.name}: add the line to your web domain and put your orders in. When you need more, move to {business.name} from your desk.</p>
              <p>A plan changes how much you can put in. It never changes what an answer means.</p>
            </div>
            <div>
              <p><strong>If it&rsquo;s really from you, it clears. If it doesn&rsquo;t clear, don&rsquo;t act on it.</strong></p>
              <p>A clear means the company signed that order or bank account as its own. It does not mean the company will pay or that goods will arrive.</p>
              <p>Looking for EMILIA Gate? <a href="/pricing">See Gate pricing</a>.</p>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter />
    </div>
  );
}
