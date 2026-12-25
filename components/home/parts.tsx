// SPDX-License-Identifier: Apache-2.0
// The real things of the clearinghouse, shown the same way on every page that explains it.
import { badgeSvg } from '@/lib/clearing/badge';
import { entryPrint, orderFacts } from '@/lib/clearing/entry';
import { typedMoney } from '@/lib/exchange/details';
import css from './site.module.css';

export const EXAMPLE_KEY = '8mQp2vXkR4tLz0aJ7hWcYd3NfB6sGu1eKi9oPxTrC5w';

/** The one line in a company's web domain, as the person who runs the domain sees it. */
export function DomainLine({ company, value = `emilia-key=${EXAMPLE_KEY}` }: { company: string; value?: string }) {
  return (
    <dl className={css.record}>
      <div><dt>Type</dt><dd>TXT</dd></div>
      <div><dt>Name</dt><dd>_emilia.{company}</dd></div>
      <div><dt>Value</dt><dd>{value}</dd></div>
    </dl>
  );
}

const ROWS = [
  ['1042', '18400.00', 'USD', '02138'],
  ['1043', '960.50', 'USD', '60607'],
  ['1044', '18400.00', 'USD', '02138'],
];

export function OrdersFile() {
  return (
    <div className={css.file}>
      <p><code>orders.csv</code></p>
      <table>
        <thead><tr><th scope="col">PO number</th><th scope="col">Total</th><th scope="col">Currency</th><th scope="col">Ship to ZIP</th></tr></thead>
        <tbody>{ROWS.map((row) => <tr key={row[0]}>{row.map((cell, i) => <td key={i}>{cell}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}

/** The very picture that /badge/<web address> serves. */
export function Badge({ company }: { company: string }) {
  const picture = `data:image/svg+xml,${encodeURIComponent(badgeSvg(company, 'live'))}`;
  // eslint-disable-next-line @next/next/no-img-element
  return <img className={css.badge} src={picture} width={240} height={64} alt={`Badge: check an order from ${company}`} />;
}

/** What leaves the company's computer: a fingerprint for each order. These are the real ones of the example orders. */
export async function OrderPrints({ company }: { company: string }) {
  const orders = [['1042', '18,400.00', '02138'], ['1043', '960.50', '60607'], ['1045', '2,175.00', '02138']];
  const prints = await Promise.all(orders.map(([number, amount, zip]) => {
    const facts = orderFacts(number, typedMoney(amount, 'USD'), zip);
    if ('wrong' in facts) throw new Error('An example order cannot be read.');
    return entryPrint(company, facts);
  }));
  return (
    <table className={css.prints}>
      <thead><tr><th scope="col">You keep</th><th scope="col">EMILIA gets</th></tr></thead>
      <tbody>
        {orders.map(([number, amount, zip], i) => (
          <tr key={number}><td><b>{number}</b><span>{amount} USD</span><span>to {zip}</span></td><td>{prints[i]}</td></tr>
        ))}
      </tbody>
    </table>
  );
}

const LIMIT = 5000;
/** One agent's orders beside its limit. The scale ends at 8,000. */
export function AgentLimit({ company }: { company: string }) {
  const orders: [string, number][] = [['2201', 1180], ['2202', 4800], ['2203', 7400]];
  const part = (amount: number) => `${amount / 80}%`;
  return (
    <figure className={css.limit}>
      <figcaption>This agent can place orders up to 5,000 USD each</figcaption>
      <ul>
        {orders.map(([number, amount]) => (
          <li key={number} data-over={amount > LIMIT ? '' : undefined}>
            <p><span>Order {number}</span><span>{amount.toLocaleString('en-US')} USD</span></p>
            <div><i style={{ width: part(amount) }} /><i style={{ left: part(LIMIT) }} /></div>
            <p>{amount > LIMIT ? 'Does not clear' : 'Clears'}</p>
          </li>
        ))}
      </ul>
      <DomainLine company={company} value={`emilia-key=${EXAMPLE_KEY};by=agents;max=${LIMIT}USD`} />
    </figure>
  );
}
