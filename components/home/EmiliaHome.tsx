// SPDX-License-Identifier: Apache-2.0
import Link from 'next/link';
import Stage from '@/components/clearing/Stage';
import { Slip, Stamp } from '@/components/clearing/ui';
import proofStats from '@/lib/proof-stats.json';
import Closing from './Closing';
import home from './emilia.module.css';
import css from './site.module.css';

const SCENES = [
  { wide: { x: 0.5, y: 0.02, scale: 1.3, tiltX: 0.42, tiltY: -0.4 }, narrow: { x: 0.1, y: 0.46, scale: 1.2, tiltX: 0.5, tiltY: -0.3 } },
  { wide: { x: 0, y: -0.86, scale: 1.75, tiltX: 0.3, tiltY: 0.12 }, narrow: { x: 0, y: -0.62, scale: 1.7, tiltX: 0.3, tiltY: 0.1 } },
];

/** What the AI asked for in the example, and how far each request gets. */
const ASKED = [
  { ask: 'Pay $8,400 to the supplier’s usual account', gets: 'Goes through', end: 'through' },
  { ask: 'Pay $8,400 to a new account', gets: 'Stops: not the usual account', end: 'stop' },
  { ask: 'Pay $14,000 to the supplier’s usual account', gets: 'Waits for a person to approve it', end: 'wait' },
] as const;

function Order({ zip, clears }: { zip: string; clears: boolean }) {
  return (
    <Slip label="Order from northwind.example" no="No. 1044" className={home.slip}>
      <dl className={css.order}>
        <div><dt>Total</dt><dd>18,400.00 USD</dd></div>
        <div className={clears ? undefined : css.changed}><dt>Delivery ZIP</dt><dd>{zip}</dd></div>
      </dl>
      <div className={css.stamped}><Stamp tone={clears ? 'yes' : 'no'}>{clears ? 'Order details match' : 'Does not clear'}</Stamp></div>
    </Slip>
  );
}

export default function EmiliaHome() {
  const counts: [string, string][] = [
    [Number(proofStats.tests.total).toLocaleString('en-US'), 'automated tests'],
    [String(proofStats.conformance.vectors), 'conformance vectors'],
    [String(proofStats.securityCase.claims), 'executable security claims'],
  ];
  return (
    <div className={css.page}>
      <Stage address="emiliaprotocol.ai" scenes={SCENES} pinned className={css.opening}>
        <section className={`${css.wrap} ${css.first} ${home.first}`} aria-labelledby="home-title">
          <h1 id="home-title"><span>Don&rsquo;t take </span><span>its word </span><span>for it.</span></h1>
          <p className={css.lead}>An email says it&rsquo;s your customer. An AI says the payment is fine. EMILIA is an open protocol for checking: who approved this, and exactly what did they approve?</p>
          <div className={`${css.actions} ${home.actions}`}>
            <a className={css.primary} href="/clearinghouse">See the Clearinghouse</a>
            <a className={css.secondary} href="/protocol">Read the protocol</a>
          </div>
        </section>

        <section className={`${css.wrap} ${home.introducing}`} aria-labelledby="clearinghouse-title" data-scene="">
          <h2 id="clearinghouse-title">Introducing the EMILIA Clearinghouse</h2>
          <p className={css.lead}>Anyone can send an order or new bank details in your company&rsquo;s name. Put your real ones in the clearinghouse. Your suppliers can check the details you signed before they ship.</p>
          <div className={`${css.actions} ${home.actions}`}>
            <a className={css.primary} href="/clearinghouse">Open the Clearinghouse</a>
            <a className={css.secondary} href="/check">Check an order, free</a>
            <Link className={css.secondary} href="/fake-orders">Purchase order fraud warnings</Link>
          </div>
          <div className={home.pair}>
            <Order zip="02138" clears />
            <Order zip="89109" clears={false} />
          </div>
          <p className={css.small}>A made-up company. The second order is the first one with a different delivery ZIP.</p>
        </section>
      </Stage>

      <section className={css.mint} aria-labelledby="idea-title">
        <div className={`${css.wrap} ${css.rule}`}>
          <h2 id="idea-title">A yes should say exactly what it was a yes to.</h2>
          <p className={css.lead}>That is the idea behind the protocol. The approver signs one exact action: this amount, to this account. Change one digit and the signature no longer fits.</p>
          <dl className={home.lines}>
            <div><dt>Pay 8,400.00 USD to account ending 22<b>1</b>0</dt><dd>The signature fits</dd></div>
            <div data-off=""><dt>Pay 8,400.00 USD to account ending 22<b>7</b>0</dt><dd>The signature does not fit</dd></div>
          </dl>
        </div>
      </section>

      <section className={css.night} aria-labelledby="gate-title">
        <div className={css.wrap}>
          <h2 id="gate-title" className={home.big}>Hire the AI. Keep your rules.</h2>
          <p className={css.lead}>EMILIA Gate holds the bank login. The AI can ask, but it can&rsquo;t go around the gate or raise its own limit.</p>
          <figure className={home.gate}>
            <ol>
              {ASKED.map(({ ask, gets, end }) => (
                <li key={ask} data-end={end}>
                  <p>{ask}</p>
                  <i aria-hidden="true" />
                  <p>{gets}</p>
                </li>
              ))}
            </ol>
            <figcaption>An example. The company&rsquo;s rule: up to $10,000, to usual accounts only. This covers the payment paths a company connects through EMILIA.</figcaption>
          </figure>
          <div className={css.actions}>
            <a className={css.secondary} href="/gate">How the Gate works</a>
            <a className={css.secondary} href="/try">Try it with Face ID</a>
            <a className={css.secondary} href="/gate/story">Read the short story</a>
          </div>
        </div>
      </section>

      <section className={css.section} aria-labelledby="receipt-title">
        <div className={`${css.wrap} ${css.two}`}>
          <div>
            <h2 id="receipt-title">Nobody grades their own homework</h2>
            <p className={css.lead}>Each payment the Gate allows gets a signed receipt. Your accountant can check it on their own computer, even offline, without asking the AI company or us.</p>
            <p>A check shows a receipt is genuine and unchanged. Which signers to trust stays your accountant&rsquo;s call.</p>
            <div className={css.actions}><a className={css.primary} href="/verify">Check a receipt in your browser</a></div>
          </div>
          <Slip label="Receipt" no="Example" className={home.receipt}>
            <dl className={css.order}>
              <div><dt>Action</dt><dd>Pay a supplier</dd></div>
              <div><dt>Amount</dt><dd>8,400.00 USD</dd></div>
              <div><dt>To</dt><dd>Account ending 2210</dd></div>
              <div><dt>Allowed by</dt><dd>Rule: up to 10,000</dd></div>
              <div><dt>Used</dt><dd>Once</dd></div>
            </dl>
            <div className={css.stamped}><Stamp tone="yes">Signature fits</Stamp></div>
          </Slip>
        </div>
      </section>

      <section className={home.open} aria-labelledby="open-title">
        <div className={css.wrap}>
          <h2 id="open-title" className={home.big}>Don&rsquo;t take ours either.</h2>
          <p className={css.lead}>The protocol and a reference Gate are open source under Apache-2.0. Read how they work, run them yourself, or build on them.</p>
          <dl className={home.counts}>
            {counts.map(([count, what]) => <div key={what}><dt>{what}</dt><dd>{count}</dd></div>)}
          </dl>
          <p className={css.small}>Those are engineering results, not customer adoption or proof of a complete deployment. The specifications are individual Internet-Drafts: proposals, not RFCs or an IETF endorsement.</p>
          <div className={css.actions}>
            <a className={css.primary} href="https://github.com/emiliaprotocol/emilia-protocol">See the code on GitHub</a>
            <a className={css.secondary} href="/proof">Inspect the proof</a>
            <a className={css.secondary} href="/docs">Read the docs</a>
          </div>
        </div>
      </section>

      <Closing title="Check the next one">
        <p className={css.lead}>Checking an order or a bank account is free. Or tell us which payments you want behind a gate.</p>
        <div className={css.actions}>
          <a className={css.primary} href="/check">Check an order</a>
          <a className={css.secondary} href="/contact">Talk to us</a>
        </div>
        <p className={`${css.small} ${home.also}`}>Also from EMILIA: the <a href="/workforce">AI workforce alpha</a>, a private local preview, and <a href="/products">the supporting tools</a>.</p>
      </Closing>
    </div>
  );
}
