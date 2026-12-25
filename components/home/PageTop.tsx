// SPDX-License-Identifier: Apache-2.0
// The dark opening of any page of the site: what is inside turns light on dark, whatever its own colors.
import type { ReactNode } from 'react';
import Stage from '@/components/clearing/Stage';
import css from './top.module.css';

const SCENES = [{ wide: { x: 0.72, y: -0.1, scale: 1.85, tiltX: 0.5, tiltY: -0.4 }, narrow: { x: 0.42, y: 0.5, scale: 1.45, tiltX: 0.5, tiltY: -0.3 } }];

export default function PageTop({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <Stage address="emiliaprotocol.ai" scenes={SCENES} className={css.top}>
      <div className={className ? `${css.in} ${className}` : css.in}>{children}</div>
    </Stage>
  );
}
