// SPDX-License-Identifier: Apache-2.0
import type { ReactNode } from 'react';
import css from './top.module.css';

export default function ClearinghouseBand({ title, href, link, children }: { title: string; href: string; link: string; children: ReactNode }) {
  return (
    <section className={css.band} aria-labelledby="clearinghouse-band">
      <div>
        <div><h2 id="clearinghouse-band">{title}</h2><p>{children}</p></div>
        <a href={href}>{link}</a>
      </div>
    </section>
  );
}
