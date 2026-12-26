// SPDX-License-Identifier: Apache-2.0
import Link from 'next/link';
import InkSeal from '@/components/clearing/InkSeal';
import Stage from '@/components/clearing/Stage';
import { Slip, Stamp } from '@/components/clearing/ui';
import { FREE_LINE } from '@/lib/clearing/plans';
import Closing from './Closing';
import NameForm from './NameForm';
import OrderDemo from './OrderDemo';
import { AgentLimit, Badge, DomainLine, OrderPrints } from './parts';
import css from './site.module.css';

/** Reported US losses from business email compromise, FBI Internet Crime Report for 2025. */
export const BEC_LOSSES_2025 = '$3.05 billion';
export const BEC_SOURCE = 'https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf';

const SCENES = [
  { wide: { x: 0.44, y: 0.02, scale: 1.2, tiltX: 0.5, tiltY: -0.35 }, narrow: { x: 0.12, y: 0.46, scale: 1.18, tiltX: 0.55, tiltY: -0.3 } },
  { wide: { x: -0.45, y: -0.36, scale: 0.76, tiltX: 0.22, tiltY: 0.32 }, narrow: { x: 0, y: 0, scale: 0.82, tiltX: 0.3, tiltY: 0.2 } },
];

export default function ClearinghouseHome() {
  return (
    <div className={css.page}>
      <Stage address="northwind.example" scenes={SCENES} pinned className={css.opening}>
        <section className={`${css.wrap} ${css.first}`} aria-labelledby="home-title">
          <h1 id="home-title"><span>If it&rsquo;s really </span><span>from you, </span><span>it clears.</span></h1>
          <p className={css.lead}>Anyone can send an order or new bank details in your company&rsquo;s name. Put your real ones in the clearinghouse, and anyone can check them, free.</p>
          <NameForm />
        </section>

        <section className={`${css.wrap} ${css.hero}`} aria-labelledby="try-title" data-scene="">
          <div>
            <h2 id="try-title">Change one digit and it falls apart</h2>
            <p className={css.lead}>A thief sends your order again with another delivery address. It looks right to a person. It does not clear.</p>
          </div>
          <OrderDemo />
        </section>
      </Stage>

      <section className={css.mint} aria-labelledby="rule-title">
        <div className={`${css.wrap} ${css.rule}`}>
          <h2 id="rule-title">Take the web address from your own records, never from the message.</h2>
          <p className={css.lead}>Anyone can join with an address of their own, even a thief. A look-alike address gets another seal, but the seal only helps the eye. It proves nothing.</p>
          <p><Link href="/fake-orders">Look up domains reported in purchase order scams</Link></p>
          <div className={css.alike}>
            <figure><InkSeal address="northwind.example" /><figcaption>northw<b>i</b>nd.example</figcaption></figure>
            <figure><InkSeal address="northwlnd.example" /><figcaption>northw<b>l</b>nd.example</figcaption></figure>
          </div>
        </div>
      </section>

      <section className={css.section} aria-labelledby="moves-title">
        <div className={css.wrap}>
          <h2 id="moves-title">Three moves and your orders can be checked</h2>
          <p className={css.lead}>Banks already do this for checks: a check that is not on the writer&rsquo;s list does not clear. This is that list, for orders and bank details.</p>

          <ol className={css.moves}>
            <li>
              <div>
                <h3>Add one line to your web domain</h3>
                <p>That is the whole sign-up. No password and no account form. Your desk writes the line, and whoever runs your web domain pastes it in.</p>
              </div>
              <div className={`${css.thing} ${css.onNight}`}><InkSeal address="northwind.example" className={css.ghost} /><DomainLine company="northwind.example" /></div>
            </li>
            <li>
              <div>
                <h3>Put in your orders and bank details</h3>
                <p>Upload a file, type them one at a time, or run a nightly script. Your own browser or system signs each one.</p>
                <p>EMILIA gets a fingerprint, not the order or the account number.</p>
              </div>
              <div className={`${css.thing} ${css.onMint}`}><InkSeal address="arden.example" className={css.ghost} /><OrderPrints company="northwind.example" /></div>
            </li>
            <li>
              <div>
                <h3>Show your badge</h3>
                <p>Put it on your supplier page, your email signature and your order forms. It tells people to check before they ship or pay.</p>
                <p>It is read live from your web domain. It stops when you leave.</p>
              </div>
              <div className={`${css.thing} ${css.onGreen}`}>
                <InkSeal address="northwind.example" className={css.ghost} />
                <div className={css.letter}>
                  <p>Suppliers: please check every order from us before you ship.</p>
                  <Badge company="northwind.example" />
                </div>
              </div>
            </li>
          </ol>
        </div>
      </section>

      <section className={css.red} aria-labelledby="thief-title">
        <div className={css.wrap}>
          <div className={css.figure}>
            <strong>{BEC_LOSSES_2025}</strong>
            <p>Reported losses from business email compromise in the United States in 2025. It works because a message in your name is easy to write. <a href={BEC_SOURCE}>FBI Internet Crime Report 2025</a></p>
          </div>
          <h2 id="thief-title">Where a thief gets stopped</h2>
          <p className={css.lead}>Two made-up examples of common tricks. Northwind buys. Arden Parts sells to Northwind.</p>
          <div className={css.cases}>
            <article className={css.case}>
              <Slip label="What Arden received" no="No. 1044" className={css.forged}>
                <dl className={css.order}>
                  <div><dt>Buyer</dt><dd>northwind.example</dd></div>
                  <div><dt>Total</dt><dd>18,400.00 USD</dd></div>
                  <div className={css.changed}><dt>Delivery ZIP</dt><dd>89109</dd></div>
                </dl>
                <div className={css.stamped}><Stamp tone="no">Does not clear</Stamp></div>
              </Slip>
              <div>
                <h3>Your order, their loading dock</h3>
                <p>Arden gets an order in Northwind&rsquo;s name. The logo, the buyer&rsquo;s name and the total all look right. Only the goods are going somewhere else.</p>
                <p><strong>It stops at Arden&rsquo;s shipping desk.</strong> Northwind signed order 1044 with another ZIP, so nothing ships.</p>
              </div>
            </article>

            <article className={css.case}>
              <figure className={`${css.mail} ${css.forged}`}>
                <header>From: <b>billing@arden-parts.example</b><br />Subject: New bank details</header>
                <blockquote>Please note our new account ending 4471. Kindly send this week&rsquo;s payment there.</blockquote>
                <footer><Stamp tone="no">Does not clear</Stamp></footer>
              </figure>
              <div>
                <h3>&ldquo;We changed banks&rdquo;</h3>
                <p>Northwind gets an email that looks like it comes from Arden, asking to pay the next invoice into a new account.</p>
                <p><strong>It stops before the payment.</strong> Northwind checks the account under <code>arden.example</code>, the web address in its own records, not the one in the email. Arden never signed it.</p>
              </div>
            </article>
          </div>
        </div>
      </section>

      <section className={css.night} aria-labelledby="agents-title">
        <div className={`${css.wrap} ${css.two}`}>
          <div>
            <h2 id="agents-title">For your people and your AI agents</h2>
            <p className={css.lead}>More orders are written by software now. Give an AI agent its own key, with a limit, in your web domain.</p>
            <p>An order above the limit does not clear, at any supplier. An agent&rsquo;s key cannot add bank details.</p>
            <p><a className={css.secondary} href="/clearinghouse/ai-agents">How it works for AI agents</a></p>
          </div>
          <AgentLimit company="northwind.example" />
        </div>
      </section>

      <section className={css.section} aria-labelledby="limits-title">
        <div className={`${css.wrap} ${css.two}`}>
          <div>
            <h2 id="limits-title">What a clear does not tell you</h2>
            <p className={css.lead}>A yes that promises too much gets people hurt, so here is where ours ends.</p>
            <h3>What a copied badge can do</h3>
            <p>A thief can copy the picture and even change its link. So the check always asks one thing first: is this the web address in your own records?</p>
          </div>
          <ul className={css.limits}>
            <li>It means the company signed that this order or bank account is its own. It does not mean the company is honest, will pay, or that goods will arrive.</li>
            <li>The number, total and delivery ZIP are checked. The street, the goods and the supplier are not.</li>
            <li>A look-alike web address can join too.</li>
            <li>A company that has not joined cannot be checked here.</li>
            <li>Whoever controls your web domain controls your line. Guard that login.</li>
          </ul>
        </div>
      </section>

      <Closing title="Put your name in the clearinghouse">
        <p className={css.lead}>{FREE_LINE} <a href="/clearinghouse/pricing">See pricing</a>.</p>
        <div className={css.actions}>
          <a className={css.primary} href="/join">Protect your name</a>
          <a className={css.secondary} href="/clearinghouse/how-it-works">See how it works</a>
        </div>
      </Closing>
    </div>
  );
}
