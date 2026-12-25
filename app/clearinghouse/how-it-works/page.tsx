// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from 'next';
import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import { Badge, DomainLine, OrdersFile } from '@/components/home/parts';
import Closing from '@/components/home/Closing';
import Masthead from '@/components/home/Masthead';
import css from '@/components/home/site.module.css';
import { FREE_LINE, PLANS } from '@/lib/clearing/plans';

const TITLE = 'How the clearinghouse works | EMILIA Clearinghouse';
const DESCRIPTION =
  'Add one line to your web domain, put in your orders and bank details, and show your badge. Anyone who gets an order in your name can check it free.';

export const metadata: Metadata = {
  title: TITLE,
  description: DESCRIPTION,
  alternates: { canonical: '/clearinghouse/how-it-works' },
  openGraph: { title: TITLE, description: DESCRIPTION, url: 'https://www.emiliaprotocol.ai/clearinghouse/how-it-works', type: 'website', images: ['/clearinghouse/opengraph-image'] },
  twitter: { card: 'summary_large_image', title: TITLE, description: DESCRIPTION, images: ['/twitter-image'] },
};

const QUESTIONS: [string, string][] = [
  ['Why does it say Not sure yet?', 'The signature holds, but something calls for a second look. The company joined, started using its key or put in this bank account within the last 14 days. Another company has a look-alike web address, the web address was registered not long ago, or it is a name under someone else’s. Or the company did not sign where the order goes. Before you ship or pay, call the company on a number you already have.'],
  ['What if someone gets into our web domain?', 'They could add a key of their own. A new key shows as new to everyone who checks for 14 days, and your desk warns you. Delete the line you did not add, and guard the login to your web domain.'],
  ['We are not in it, but someone uses our name. What can we do?', 'Join. Then your real orders clear and an order you did not sign does not. Tell your suppliers to check, and give them your web address yourself.'],
  ['Does my supplier need an account?', 'No. They open the check page, type your web address, the order number, the total and the delivery ZIP or postal code, and get an answer. It is free.'],
  ['What if we change an order?', 'Put in the new one. Your desk sees that the number is in already and offers to take back the old one, so that the old details stop clearing.'],
  ['What if our key is stolen?', 'Delete the line from your web domain. Nothing signed with that key clears any more, once the change has spread, which can take a day. Then make a new key, add its line and put your open orders in again.'],
  ['What about a company with a web address like ours?', 'It can join, because it controls its own web address. That is why every answer names the web address that was checked, and why people should take yours from their own records, not from the message. Each web address also gets its own seal. The seal helps the eye and proves nothing.'],
  ['Does it work with our ordering system?', `Yes, if it can export a CSV file or run a script. Upload the file at your desk, or send orders from a nightly script. ${PLANS.enterprise.name} adds a connection to your order system.`],
  ['We have not put every order in yet. What happens?', 'Orders you have not put in do not clear. Tell suppliers when you start, and have them call you on a number they already have if an order does not clear.'],
  ['Can we leave?', 'Yes. Delete the line from your web domain. Your badge stops and nothing of yours clears.'],
];

export default function HowItWorksPage(): React.ReactElement {
  return (
    <div>
      <SiteNav activePage="Clearinghouse" />
      <main className={css.page}>
        <Masthead address="northwind.example">
          <h1>How the clearinghouse works</h1>
          <p className={css.lead}>You tell the clearinghouse which orders and bank details are yours. Whoever gets one in your name checks it before shipping or paying. If it doesn&rsquo;t clear, they don&rsquo;t act on it.</p>
        </Masthead>

        <section className={css.mint} aria-labelledby="rule-title">
          <div className={`${css.wrap} ${css.rule}`}>
            <h2 id="rule-title">Take the web address from your own records, never from the message.</h2>
            <p className={css.lead}>Anyone can join with an address of their own, even a thief.</p>
          </div>
        </section>

        <section className={`${css.section} ${css.sheet}`} aria-labelledby="moves-title">
          <div className={css.wrap}>
            <h2 id="moves-title">The three moves</h2>

            <div className={css.move}>
              <div>
                <h3>Add one line to your web domain</h3>
                <p>Your desk makes a key in your browser and gives you a key file to keep. It also writes one line for your web domain: a TXT record that holds the public half of the key.</p>
                <p>Whoever runs your web domain adds it. Only someone in charge of your web address can do that, so it is the whole sign-up.</p>
              </div>
              <div className={`${css.thing} ${css.onNight}`}><DomainLine company="northwind.example" /></div>
            </div>

            <div className={css.move}>
              <div>
                <h3>Put in your orders and bank details</h3>
                <p>For an order: its number, total, currency and, if you like, the delivery ZIP or postal code. Include the ZIP. Without it, an order sent to another place passes the signature check, and the answer says Not sure yet.</p>
                <p>For a bank account: the IBAN, or the account number with the bank&rsquo;s code.</p>
                <p>Upload a file, type them one at a time, or run a nightly script. Each one is signed with your key before it leaves your computer.</p>
              </div>
              <div className={`${css.thing} ${css.onMint}`}><OrdersFile /></div>
            </div>

            <div className={css.move}>
              <div>
                <h3>Show your badge</h3>
                <p>Put it where people meet your orders: your supplier page, your email signature, your order forms. It links to the check for your web address.</p>
                <p>It is read live from your web domain. When you delete your line it turns off, once the change has spread.</p>
              </div>
              <div className={`${css.thing} ${css.onGreen}`}><Badge company="northwind.example" /></div>
            </div>
          </div>
        </section>

        <section className={css.section} aria-labelledby="example-title">
          <div className={css.wrap}>
            <h2 id="example-title">One order, seen from both sides</h2>
            <p className={css.lead}>Northwind orders parts from Arden. Both companies are made up.</p>
            <div className={css.side}>
              <div>
                <h3>Northwind, who sends the order</h3>
                <ol className={css.steps}>
                  <li>Writes order 1042 for 18,400.00 USD, to ZIP 02138, in its usual system.</li>
                  <li>That night a script reads the new orders, signs each one and sends it to the clearinghouse.</li>
                  <li>Emails the order once it is in.</li>
                  <li>At its desk, sees how often its orders were checked and how often the answer was no. A no can mean somebody is using its name.</li>
                </ol>
              </div>
              <div>
                <h3>Arden, who receives it</h3>
                <ol className={css.steps}>
                  <li>Gets the order by email.</li>
                  <li>Opens the check page, types northwind.example from its own records, not from the email, and says that is where it came from.</li>
                  <li>Types the order number, total and delivery ZIP as they stand on the order.</li>
                  <li>Checks that the signed details match. Before shipping, Arden also confirms the full address, goods and intended supplier. If anything differs, Arden holds the order and calls Northwind using a number from its own records.</li>
                </ol>
              </div>
            </div>
          </div>
        </section>

        <section className={`${css.section} ${css.sheet}`} aria-labelledby="sees-title">
          <div className={css.wrap}>
            <h2 id="sees-title">What EMILIA sees and does not see</h2>
            <p className={css.lead}>A fingerprint is a short code worked out from the details. The same details give the same code.</p>
            <div className={css.side}>
              <div>
                <h3>We see</h3>
                <ul className={css.plain}>
                  <li>Your web address and the key lines in your web domain.</li>
                  <li>A fingerprint of each order and bank account, with your signature and its dates.</li>
                  <li>How many checks about you cleared and how many did not.</li>
                  <li>Reports people send to you through us, in their words.</li>
                </ul>
              </div>
              <div>
                <h3>We do not get</h3>
                <ul className={css.plain}>
                  <li>Your orders or account numbers. Your own computer turns them into fingerprints.</li>
                  <li>Your list in your own words. We keep a locked copy that only your key opens.</li>
                  <li>What somebody types on the check page. Only the fingerprint is sent.</li>
                  <li>Your secret key. It stays with you.</li>
                </ul>
              </div>
            </div>
            <p className={css.small}>Two honest limits. Somebody who already knows most of an order could test guesses against its fingerprint. Bank accounts are made slow to guess. And a program that sends us plain details to check, instead of a fingerprint, does send them to us.</p>
          </div>
        </section>

        <section className={css.section} aria-labelledby="down-title">
          <div className={`${css.wrap} ${css.two}`}>
            <div>
              <h2 id="down-title">If EMILIA is down or wrong</h2>
              <p>A check that cannot be made is a no. Nobody gets a yes because we are away.</p>
              <p>We cannot make up an order. The reader&rsquo;s own computer checks your signature against the key it reads in your web domain itself.</p>
              <p>We could hide an order or a cancellation, and the page itself comes from us. Whoever does not want to rely on that can use <a href="/emilia-clearinghouse.mjs" download>the free script</a>.</p>
              <p>The reader&rsquo;s computer reads your web domain through public DNS services run by Cloudflare and Google. They see which web address was looked up and nothing about the order. When the reader&rsquo;s network blocks that look, the result says so.</p>
              <p>A company can leave at any time by deleting one line. The change can take a day to spread.</p>
            </div>
            <div>
              <h3>What a clear does not tell you</h3>
              <ul className={css.limits}>
                <li>It does not mean the company is honest, will pay, or that goods will arrive. It means the company signed that this order or bank account is its own.</li>
                <li>The number, total and delivery ZIP are checked. The street, the goods and the supplier are not.</li>
                <li>A company that has not joined cannot be checked here.</li>
                <li>Whoever controls a web domain controls its line. Guard that login.</li>
              </ul>
            </div>
          </div>
        </section>

        <section className={`${css.section} ${css.sheet}`} aria-labelledby="questions-title">
          <div className={css.wrap}>
            <h2 id="questions-title">Questions</h2>
            <dl className={css.faq}>
              {QUESTIONS.map(([question, answer]) => (
                <div key={question}><dt>{question}</dt><dd>{answer}</dd></div>
              ))}
            </dl>
          </div>
        </section>

        <Closing title={<>Start with today&rsquo;s open orders</>} address="northwind.example">
          <p className={css.lead}>{FREE_LINE}</p>
          <div className={css.actions}>
            <a className={css.primary} href="/join">Protect your name</a>
            <a className={css.secondary} href="/check">Check an order</a>
          </div>
        </Closing>
      </main>
      <SiteFooter />
    </div>
  );
}
