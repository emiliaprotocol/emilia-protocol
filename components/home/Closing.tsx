// SPDX-License-Identifier: Apache-2.0
// The dark end of a page: one line and what to do next, inside the seal. Goes inside an element with site.module.css's .page.
import type { ReactNode } from 'react';
import Stage from '@/components/clearing/Stage';
import css from './site.module.css';

const SCENES = [{ wide: { x: 0, y: 0, scale: 1.75, tiltX: 0.3, tiltY: 0.15 }, narrow: { x: 0, y: 0, scale: 1.9, tiltX: 0.3, tiltY: 0.15 } }];

export default function Closing({ title, address = 'emiliaprotocol.ai', children }: { title: ReactNode; address?: string; children: ReactNode }) {
  return (
    <Stage address={address} scenes={SCENES} className={css.last}>
      <section className={`${css.wrap} ${css.closing}`} aria-labelledby="closing-title">
        <h2 id="closing-title">{title}</h2>
        {children}
      </section>
    </Stage>
  );
}
