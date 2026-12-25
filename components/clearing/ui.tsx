// SPDX-License-Identifier: Apache-2.0
// The look of the clearinghouse: a printed form on tinted security paper, a line
// seal for every web address, and a stamp for the answer.
import type { ReactNode } from 'react';
import { bandPaths, sealPaths } from '@/lib/clearing/seal';
import css from './clearing.module.css';

/** The seal of one web address. Decoration, so a screen reader skips it. */
export function Seal({ address, size = 96, className }: { address: string; size?: number; className?: string }) {
  const small = size < 64;
  return (
    <svg className={className ? `${css.seal} ${className}` : css.seal} width={size} height={size} viewBox="-100 -100 200 200" fill="none" stroke="currentColor" strokeWidth={small ? 2.8 : 1.1} aria-hidden="true">
      {sealPaths(address, small ? 5 : 11).map((d) => <path key={d} d={d} />)}
    </svg>
  );
}
const BAND = bandPaths(220, 24, 9);
/** The printed edge of a form. */
export function Band() {
  return (
    <svg className={css.band} aria-hidden="true" width="100%" height="24">
      <defs><pattern id="cl-band" width="220" height="24" patternUnits="userSpaceOnUse">{BAND.map((d) => <path key={d} d={d} fill="none" stroke="currentColor" strokeWidth=".7" />)}</pattern></defs>
      <rect width="100%" height="24" fill="url(#cl-band)" />
    </svg>
  );
}
/** A printed form. `label` stands small at the top left, `no` at the top right like the number of a check. */
export function Slip({ label, no, tone, children, className }: { label?: ReactNode; no?: ReactNode; tone?: 'yes' | 'no' | 'unsure'; children: ReactNode; className?: string }) {
  return (
    <section className={[css.slip, tone && css[tone], className].filter(Boolean).join(' ')}>
      <Band />
      {(label || no) && <header className={css.slipHead}><span>{label}</span><span className={css.no}>{no}</span></header>}
      <div className={css.slipBody}>{children}</div>
    </section>
  );
}
/** The answer, as a stamp. The words are read out, so they must say everything. */
export function Stamp({ tone, children }: { tone: 'yes' | 'no' | 'unsure'; children: ReactNode }) {
  return <p className={`${css.stamp} ${css[`${tone}Stamp`]}`}>{children}</p>;
}
