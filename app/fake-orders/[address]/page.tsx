// SPDX-License-Identifier: Apache-2.0
// One static page for every published fake address and every organization's real one. A fake address is shown as text and never linked to.
import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import Masthead from '@/components/home/Masthead';
import site from '@/components/home/site.module.css';
import css from '@/components/clearing/fakes.module.css';
import { NOTICES, PUBLISHED_FAKES, type Notice } from '@/lib/clearing/published-fakes';
import { inWords, pageMetadata } from '../words';

type PageParams = { params: Promise<{ address: string }> };

export const dynamicParams = false;

export function generateStaticParams() {
  return [...PUBLISHED_FAKES.map(({ address }) => ({ address })), ...NOTICES.map(({ real }) => ({ address: real }))];
}

/** Exact addresses only: this page says nothing about names under a listed one. */
function find(address: string): { fake: boolean; notice: Notice } | null {
  const listed = PUBLISHED_FAKES.find((one) => one.address === address);
  if (listed) return { fake: true, notice: listed.notice };
  const real = NOTICES.find((notice) => notice.real === address);
  return real ? { fake: false, notice: real } : null;
}

export async function generateMetadata({ params }: PageParams): Promise<Metadata> {
  const { address } = await params;
  const found = find(address);
  if (!found) return {};
  const { name, real, fakes } = found.notice;
  const path = `/fake-orders/${address}`;
  if (found.fake) {
    return pageMetadata(path, `${address} | Purchase order fraud warning from ${name}`, `${name} lists ${address} as a fake used in its name. Its own address is ${real}. Check any order free.`);
  }
  return pageMetadata(path, `Fake order addresses used in the name of ${name}`, fakes.length > 0
    ? `The fake addresses ${name} has published. Its own address is ${real}. Check any order free.`
    : `${name}’s own address is ${real}. Its notice names no fake address. Check any order free.`);
}

function Source({ notice }: { notice: Notice }) {
  return (
    <p>Source: <a href={notice.source}>the notice published by {notice.name}</a>. Read on {inWords(notice.read)}.{notice.updated && ` The notice says it was last updated ${notice.updated}.`}</p>
  );
}

function Verify({ notice }: { notice: Notice }) {
  return notice.verify ? <p>{notice.name} asks suppliers to send an order they doubt to <span className={css.address}>{notice.verify}</span>.</p> : null;
}

function Fakes({ addresses }: { addresses: string[] }) {
  return (
    <ul className={css.list}>
      {addresses.map((fake) => <li key={fake}><a className={css.address} href={`/fake-orders/${fake}`}>{fake}</a></li>)}
    </ul>
  );
}

const CheckReal = ({ real }: { real: string }) => (
  <div className={site.actions}><a className={site.primary} href={`/check#${real}`}>Check an order from {real}</a></div>
);

export default async function FakeOrderPage({ params }: PageParams) {
  const { address } = await params;
  const found = find(address);
  if (!found) notFound();
  const { notice } = found;
  const { name, real, fakes } = notice;
  const url = `https://www.emiliaprotocol.ai/fake-orders/${address}`;
  const evidence = {
    '@context': 'https://schema.org',
    '@type': 'WebPage',
    url,
    name: found.fake ? `${address} | Purchase order fraud warning from ${name}` : `${name} supplier notice`,
    citation: notice.source,
    breadcrumb: {
      '@type': 'BreadcrumbList',
      itemListElement: [
        { '@type': 'ListItem', position: 1, name: 'Purchase order fraud warnings', item: 'https://www.emiliaprotocol.ai/fake-orders' },
        { '@type': 'ListItem', position: 2, name, item: `https://www.emiliaprotocol.ai/fake-orders/${real}` },
        ...(found.fake ? [{ '@type': 'ListItem', position: 3, name: address, item: url }] : []),
      ],
    },
  };
  const others = fakes.filter((fake) => fake !== address);
  return (
    <div>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(evidence).replace(/</g, '\\u003c') }} />
      <SiteNav activePage="Clearinghouse" />
      <main className={site.page}>
        {found.fake ? (
          <>
            <Masthead address={real}>
              <h1 className={css.title}><span className={css.address}>{address}</span> is not {name}</h1>
              <p className={site.lead}>{name} lists <span className={css.address}>{address}</span> as a fake address used in its name. Its own address is <span className={css.address}>{real}</span>.</p>
              <p className={site.lead}><strong>Do not ship or pay on an order from this address.</strong></p>
              <CheckReal real={real} />
            </Masthead>
            <section className={site.section} aria-label="Where this comes from">
              <div className={site.wrap}>
                <Source notice={notice} />
                <Verify notice={notice} />
                {others.length > 0 && (
                  <>
                    <h2>Other fake addresses published for {name}</h2>
                    <Fakes addresses={others} />
                  </>
                )}
                <p><a href={`/fake-orders/${real}`}>Everything listed for {name}</a></p>
              </div>
            </section>
          </>
        ) : (
          <>
            <Masthead address={real}>
              <h1 className={css.title}>Fake order addresses used in the name of {name}</h1>
              <p className={site.lead}>{name}&rsquo;s own address is <span className={css.address}>{real}</span>.</p>
              <CheckReal real={real} />
            </Masthead>
            <section className={site.section} aria-label="What the notice says">
              <div className={site.wrap}>
                {fakes.length > 0 ? <Fakes addresses={fakes} /> : <p>Its notice names no fake address. It says how to check an order.</p>}
                <Source notice={notice} />
                <Verify notice={notice} />
                <div className={css.box}>
                  <p>Do you run <span className={css.address}>{real}</span>? One line in your web domain lets any seller check an order in your name.</p>
                  <p><a href={`/join#${real}`}>Protect {real}</a></p>
                </div>
              </div>
            </section>
          </>
        )}
      </main>
      <SiteFooter />
    </div>
  );
}
