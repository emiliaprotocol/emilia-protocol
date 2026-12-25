// SPDX-License-Identifier: Apache-2.0
/**
 * Every web address has its own seal: a line pattern like the ones printed on
 * checks and banknotes, drawn from the address itself. An address that only
 * looks like another one gets a different seal. It is a help for the eye and
 * proves nothing.
 */
function seed(text: string): () => number {
  let state = 0x811c9dc5;
  for (const byte of new TextEncoder().encode(text)) state = Math.imul(state ^ byte, 0x01000193) >>> 0;
  return () => { // mulberry32
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
/** What the address decides about its seal. */
export interface SealShape { petals: number; inner: number; deep: number; fine: number; lean: number; hole: number; twist: number }
export function sealShape(address: string): SealShape {
  const next = seed(address);
  for (let i = 0; i < 4; i += 1) next();
  const petals = 4 + Math.floor(next() * 11);
  const inner = petals * (1 + Math.floor(next() * 4));
  const [deep, fine, lean, hole] = [0.06 + next() * 0.3, 0.02 + next() * 0.1, next() * Math.PI, 0.16 + next() * 0.4];
  const twist = (next() < 0.5 ? -1 : 1) * (0.2 + next() * 1.6);
  return { petals, inner, deep, fine, lean, hole, twist };
}
/** Closed line paths in a square from -100 to 100, outermost first. Only digits, signs and the letters M, L and Z. */
export function sealPaths(address: string, lines = 9, steps = 240): string[] {
  const { petals, inner, deep, fine, lean, hole, twist } = sealShape(address);
  return Array.from({ length: lines }, (_, line) => {
    const depth = line / (lines - 1);
    const size = 96 * (1 - depth * (1 - hole)) / (1 + deep + fine);
    const points = Array.from({ length: steps }, (_unused, step) => {
      const angle = (step / steps) * 2 * Math.PI;
      const turn = twist * depth * (2 * Math.PI / petals) * 2;
      const radius = size * (1 + deep * Math.cos(petals * angle + lean + turn * petals / 2) + fine * Math.cos(inner * angle - turn * petals));
      return `${(radius * Math.cos(angle)).toFixed(1)} ${(radius * Math.sin(angle)).toFixed(1)}`;
    });
    return `M${points.join('L')}Z`;
  });
}
/** A band of crossing waves, for the edge of a form. Repeats every `width`. */
export const bandPaths = (width: number, height: number, lines = 7): string[] => Array.from({ length: lines }, (_, line) => {
  const phase = (line / lines) * Math.PI * 2;
  const points = Array.from({ length: 121 }, (_unused, step) => {
    const x = step / 120;
    const y = 0.5 + 0.46 * Math.sin(x * Math.PI * 4 + phase) * Math.cos(x * Math.PI * 2);
    return `${(x * width).toFixed(1)} ${(y * height).toFixed(1)}`;
  });
  return `M${points.join('L')}`;
});
