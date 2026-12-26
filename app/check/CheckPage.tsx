// SPDX-License-Identifier: Apache-2.0
import Link from 'next/link';
import Checker from '@/components/clearing/Checker';
import Stage, { BESIDE_FORM } from '@/components/clearing/Stage';
import css from '@/components/clearing/check.module.css';

export default function CheckPage() {
  return (
    <main>
      <Stage address="northwind.example" scenes={BESIDE_FORM} pinned form>
      <div className={css.main}>
      <h1>Is this order really from them?</h1>
      <p className={css.lead}>Check an order, or new bank details, against what the company itself signed. If it&rsquo;s really from them, it clears. If it doesn&rsquo;t clear, don&rsquo;t act on it. Free, with no account.</p>
      <Checker />
      <p className={css.under}>Got a signed file or a link? <Link className={css.text} href="/order">Check it here</Link>.</p>
      <p className={css.under}>Got an order from an odd address? <Link className={css.text} href="/fake-orders">See the fake addresses that organizations have published</Link>.</p>
      </div>
      </Stage>
      <div className={css.plain}>
      <section className={css.meaning} aria-labelledby="meaning">
        <h2 id="meaning">What clears means, and what it does not</h2>
        <p><strong>Clears means</strong> the company signed that this order, or this bank account, is its own. Your computer reads the key in the company&rsquo;s web domain itself and checks the signature. It reads it through a public DNS service, which sees the web address and nothing of the order.</p>
        <p><strong>What we can and cannot do.</strong> We could hide that an order is here or was taken back, but we cannot make up an order. If your network stops your computer from reading the key, the result says so, and relies on EMILIA for the key.</p>
        <p><strong>It does not mean</strong> that the company is honest, that it will pay, or that goods will arrive. It does not check the street, the items, or which supplier the order was meant for. No bank confirms an account.</p>
        <p><strong>Not sure yet</strong> means something is too new, missing or odd, or the web address is not from your own records. Call the company on a number you already have.</p>
        <p><strong>Check the web address.</strong> A thief can join with a web address of their own. Take the address from your own records, not from the message.</p>
        <p><strong>Not in the clearinghouse?</strong> Then nothing can clear. We still say what we know about the address: whether the organization it copies has listed it as a fake, whether it looks like a real one, and how new it is. Call the company on a number you already have.</p>
      </section>
      </div>
    </main>
  );
}
