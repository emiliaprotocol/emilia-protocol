'use client';
// SPDX-License-Identifier: Apache-2.0
// The dark field that a page opens on, with the living seal behind the words.
// The words and forms on it say what they show with <SealShows />; the seal follows.

import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { startLivingSeal, type LivingSealHandle, type Pose } from './living-seal';
import { Seal } from './ui';
import css from './stage.module.css';

export interface Scene { wide: Pose; narrow: Pose }
interface Shown { address?: string; whole?: number }
interface StageControls { show(scene: number, next: Shown): void }

const StageContext = createContext<StageControls | null>(null);

/** How whole the seal looks beside each answer. The answer itself is always in words. */
const WHOLE = { yes: 1, unsure: 0.62, no: 0 } as const;
/** Put where an address or an answer is shown: the seal behind follows it for as long as it is there. Does nothing outside a stage. */
export function SealShows({ scene = 0, address, tone }: { scene?: number; address?: string; tone?: keyof typeof WHOLE }) {
  const stage = useContext(StageContext);
  useEffect(() => { if (address) stage?.show(scene, { address }); return () => { if (address) stage?.show(scene, { address: undefined }); }; }, [stage, scene, address]);
  useEffect(() => { if (tone) stage?.show(scene, { whole: WHOLE[tone] }); return () => { if (tone) stage?.show(scene, { whole: 1 }); }; }, [stage, scene, tone]);
  return null;
}

/** A form on the left, the seal on the right. On a phone the seal stands behind the title. */
export const BESIDE_FORM: Scene[] = [{ wide: { x: 0.52, y: -0.05, scale: 0.92, tiltX: 0.36, tiltY: -0.42 }, narrow: { x: 0.5, y: 0.58, scale: 1.05, tiltX: 0.4, tiltY: -0.3 } }];

const NARROW = 0.85; // Below this width for each height, the seal goes above the words instead of beside them.

/**
 * With `pinned` the seal stays on the screen while the stage scrolls by. With
 * more than one scene it moves from one to the next as the element marked
 * data-scene comes up. On a phone it stands in the gap that element leaves for
 * it, marked data-gap, if there is one. With `form` it is dimmed on a phone, where it stands
 * behind words that have to be read.
 */
export default function Stage({ address, scenes, pinned = false, form = false, className, children }: { address: string; scenes: Scene[]; pinned?: boolean; form?: boolean; className?: string; children: ReactNode }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const stage = useRef<HTMLDivElement>(null);
  const update = useRef<() => void>(() => {});
  const shown = useRef<Shown[]>([]);
  const [flat, setFlat] = useState(false);
  const plan = useRef({ address, scenes });

  useEffect(() => {
    const [paper, box] = [canvas.current, stage.current];
    if (!paper || !box) return undefined;
    const { address: own, scenes: all } = plan.current;
    const marks = [...box.querySelectorAll<HTMLElement>('[data-scene]')];
    const now = () => {
      const kind = paper.clientWidth / Math.max(1, paper.clientHeight) < NARROW ? 'narrow' : 'wide';
      let pose = all[0][kind];
      let scene = 0;
      marks.forEach((mark, i) => {
        const up = 1 - (mark.getBoundingClientRect().top / window.innerHeight - 0.2) / 0.6;
        const t = Math.min(1, Math.max(0, up));
        const [a, b, part] = [pose, { ...all[i + 1][kind] }, t * t * (3 - 2 * t)];
        const gap = kind === 'narrow' ? mark.querySelector('[data-gap]')?.getBoundingClientRect() : undefined;
        if (gap) { const on = paper.getBoundingClientRect(); b.y = 1 - (2 * ((gap.top + gap.bottom) / 2 - on.top)) / on.height; }
        const mix = (key: keyof Pose) => a[key] + (b[key] - a[key]) * part;
        pose = { x: mix('x'), y: mix('y'), scale: mix('scale'), tiltX: mix('tiltX'), tiltY: mix('tiltY') };
        if (t > 0.5) scene = i + 1;
      });
      const { address: next, whole = 1 } = shown.current[scene] ?? {};
      return { address: next || own, whole, pose };
    };
    let seal: LivingSealHandle | null = null;
    try { seal = startLivingSeal(paper, now()); } catch { /* No drawing here. */ }
    if (!seal) { setFlat(true); return undefined; }
    const follow = () => seal.set(now());
    update.current = follow;
    window.addEventListener('scroll', follow, { passive: true });
    window.addEventListener('resize', follow);
    return () => { update.current = () => {}; window.removeEventListener('scroll', follow); window.removeEventListener('resize', follow); seal.stop(); };
  }, []);

  const controls = useMemo<StageControls>(() => ({
    show(scene, next) { shown.current[scene] = { ...shown.current[scene], ...next }; update.current(); },
  }), []);

  return (
    <StageContext.Provider value={controls}>
      <div ref={stage} data-under-nav="" className={[css.stage, className].filter(Boolean).join(' ')}>
        <div className={css.track} aria-hidden="true">
          <div className={[pinned ? css.pinned : css.scene, form ? css.form : ''].join(' ').trim()}>
            {flat ? <Seal address={address} size={900} className={css.flat} /> : <canvas ref={canvas} />}
          </div>
        </div>
        <div className={css.front}>{children}</div>
      </div>
    </StageContext.Provider>
  );
}
