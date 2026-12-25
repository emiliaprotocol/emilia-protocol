// SPDX-License-Identifier: Apache-2.0
// The dark top of a page that explains something. Goes inside an element with site.module.css's .page.
import type { ReactNode } from 'react';
import Stage from '@/components/clearing/Stage';
import css from './site.module.css';

const SCENES = [{ wide: { x: 0.72, y: -0.1, scale: 1.85, tiltX: 0.5, tiltY: -0.4 }, narrow: { x: 0.42, y: 0.42, scale: 1.45, tiltX: 0.5, tiltY: -0.3 } }];

export default function Masthead({ address = 'emiliaprotocol.ai', children }: { address?: string; children: ReactNode }) {
  return (
    <Stage address={address} scenes={SCENES} className={css.top}>
      <div className={`${css.wrap} ${css.intro}`}>{children}</div>
    </Stage>
  );
}
