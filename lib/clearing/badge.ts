// SPDX-License-Identifier: Apache-2.0
/**
 * The badge a company shows on its own pages. It does not say that the page it
 * stands on can be trusted. It says where to check an order, so on a copied page
 * it sends the reader to a check that fails.
 */
import { sealPaths } from './seal.js';

export type BadgeState = 'live' | 'off' | 'unknown';
export type BadgeTone = 'light' | 'dark';

// The colors of app/clearing.css. A picture cannot read a page's variables.
const TONES = {
  light: { card: '#ffffff', line: '#b4c9bd', ink: '#04110d', soft: '#47584f', green: '#0a5c41', seal: ['#0a5c41', '#1f8a63', '#a8742a'] },
  dark: { card: '#04110d', line: '#274437', ink: '#ffffff', soft: '#a9c0b3', green: '#8fe0ba', seal: ['#5fd3a0', '#e9c77b', '#d9764a'] },
} as const;
const GREY = { light: { card: '#f1f3f2', line: '#b9c0bd', ink: '#3c4441', soft: '#59625e', green: '#59625e', seal: ['#8a928e', '#8a928e', '#8a928e'] },
  dark: { card: '#1b211f', line: '#4a5350', ink: '#d5dbd8', soft: '#a5ada9', green: '#a5ada9', seal: ['#6d7672', '#6d7672', '#6d7672'] } } as const;

const escaped = (text: string) => text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const ROOM = 160; // For the text, from x=68 to the right edge.
const MONO = 0.6; // Width of one character, as a part of the type size.
const SMALLEST = 11;
const SMALL_MOST = Math.floor(ROOM / (10 * MONO));
/**
 * The whole web address, on two lines when it is long. Nothing is left out of
 * the middle, since that is where a look-alike would hide. Of a very long one
 * the end stays, because the end says whose it is.
 */
export function nameLines(company: string): string[] {
  if (company.length <= Math.floor(ROOM / (SMALLEST * MONO))) return [company];
  const name = company.length <= 2 * SMALL_MOST ? company : `\u2026${company.slice(1 - 2 * SMALL_MOST)}`;
  const breaks = [...name.matchAll(/[.-]/g)].map((match) => match.index + 1).filter((at) => at <= SMALL_MOST && name.length - at <= SMALL_MOST);
  const at = breaks.at(-1) ?? SMALL_MOST;
  return [name.slice(0, at), name.slice(at)];
}

export function badgeSvg(company: string, state: BadgeState, tone: BadgeTone = 'light'): string {
  const color = (state === 'off' ? GREY : TONES)[tone];
  const names = nameLines(company);
  const size = names.length > 1 ? 10 : Math.min(14, Math.floor((ROOM / (names[0].length * MONO)) * 10) / 10);
  const [top, bottom] = state === 'live' ? ['Check an order from', 'If it clears, it\u2019s ours'] : state === 'off' ? ['Order check for', 'Not active'] : ['Check this company', ''];
  const label = [top, company, bottom].filter(Boolean).join(' ');
  const sans = "-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
  const mono = "ui-monospace,Menlo,Consolas,monospace";
  const display = "Georgia,'Times New Roman',serif";
  const line = (y: number, attributes: string, text: string) => `<text x="68" y="${y}" ${attributes}>${escaped(text)}</text>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="240" height="64" viewBox="0 0 240 64" role="img" aria-label="${escaped(label)}">`
    + `<title>${escaped(label)}</title>`
    + `<linearGradient id="ink" gradientUnits="userSpaceOnUse" x1="-80" y1="-90" x2="80" y2="90">${color.seal.map((ink, i) => `<stop offset="${i * 0.5}" stop-color="${ink}"/>`).join('')}</linearGradient>`
    + `<rect x="0.5" y="0.5" width="239" height="63" rx="6" fill="${color.card}" stroke="${color.line}"/>`
    + `<g transform="translate(34 32) scale(0.265)" fill="none" stroke="url(#ink)" stroke-width="2">${sealPaths(company, 9).map((d) => `<path d="${d}"/>`).join('')}</g>`
    + line(names.length > 1 ? (bottom ? 14 : 19) : bottom ? 19 : 26, `font-family="${sans}" font-size="11" fill="${color.soft}"`, top)
    + names.map((name, row) => line(names.length > 1 ? (bottom ? 27 : 34) + row * 12 : bottom ? 36 : 45,
      `font-family="${mono}" font-size="${size}" font-weight="600" fill="${color.ink}" textLength="${Math.round(name.length * size * MONO)}" lengthAdjust="spacingAndGlyphs"`, name)).join('')
    + (bottom ? line(names.length > 1 ? 55 : 53, `font-family="${display}" font-size="${names.length > 1 ? 12.5 : 14}" font-weight="600" fill="${color.green}"`, bottom) : '')
    + '</svg>';
}
