// SPDX-License-Identifier: Apache-2.0
import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import Masthead from '@/components/home/Masthead';
import site from '@/components/home/site.module.css';
import css from '@/components/clearing/fakes.module.css';
import { NOTICES, PUBLISHED_FAKES } from '@/lib/clearing/published-fakes';
import LookUp from './LookUp';
import { pageMetadata } from './words';

const sorted = [...NOTICES].sort((a, b) => a.name.localeCompare(b.name, 'en'));
const named = sorted.filter((notice) => notice.fakes.length > 0);
const unnamed = sorted.filter((notice) => notice.fakes.length === 0);
const COUNT = `${PUBLISHED_FAKES.length} fake addresses, published by ${named.length} organizations.`;

export const metadata = pageMetadata(
  '/fake-orders',
  'Fake order addresses, as published | EMILIA Clearinghouse',
  `${COUNT} Each links to the organization’s own notice. Check any order free.`,
);

export default function FakeOrdersPage() {
  return (
    <div>
      <SiteNav activePage="Clearinghouse" />
      <main className={site.page}>
        <Masthead>
          <h1 className={css.title}>Fake order addresses, as the real organizations published them</h1>
          <p className={site.lead}>Every address here was published as a fake by the organization it copies, on that organization&rsquo;s own website. We link to each notice and say when we read it.</p>
          <LookUp />
        </Masthead>

        <section className={site.section} aria-labelledby="named-title">
          <div className={site.wrap}>
            <h2 id="named-title">Organizations that published fakes</h2>
            <p>{COUNT}</p>
            <ul className={css.list}>
              {named.map((notice) => (
                <li key={notice.real}>
                  <a href={`/fake-orders/${notice.real}`}>{notice.name}</a>
                  <span className={css.address}>{notice.real}</span>
                  <span>{notice.fakes.length === 1 ? '1 fake address' : `${notice.fakes.length} fake addresses`}</span>
                </li>
              ))}
            </ul>

            <h3>Notices that say where to ask</h3>
            <p>These name no fake address.</p>
            <ul className={css.list}>
              {unnamed.map((notice) => (
                <li key={notice.real}>
                  <a href={`/fake-orders/${notice.real}`}>{notice.name}</a>
                  <span className={css.address}>{notice.real}</span>
                </li>
              ))}
            </ul>
          </div>
        </section>

        <section className={`${site.section} ${site.sheet}`} aria-labelledby="is-title">
          <div className={site.wrap}>
            <h2 id="is-title">What this list is, and what it is not</h2>
            <p>It only repeats what each organization published.</p>
            <p>An address that is not listed is not thereby real. Thieves register new ones all the time.</p>
            <p>Free-mail addresses, phone numbers and people&rsquo;s names are left out on purpose.</p>
            <p>If a listing is wrong or out of date, the organization&rsquo;s own notice counts, not this page.</p>
          </div>
        </section>

        <section className={`${site.section} ${site.sheet}`} aria-labelledby="yours-title">
          <div className={site.wrap}>
            <h2 id="yours-title">Is your organization&rsquo;s name being used?</h2>
            <p>One line in your web domain lets any seller check an order in your name.</p>
            <p><a href="/join">Protect your name</a></p>
          </div>
        </section>

        <section className={`${site.section} ${site.sheet}`} aria-labelledby="missing-title">
          <div className={site.wrap}>
            <h2 id="missing-title">Did your organization publish a notice that is missing here?</h2>
            <p>We add addresses only from an organization&rsquo;s own published notice.</p>
            <p><a href="/contact">Contact us</a></p>
          </div>
        </section>
      </main>
      <SiteFooter />
    </div>
  );
}
