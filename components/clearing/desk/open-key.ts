// SPDX-License-Identifier: Apache-2.0
// The open key lives here and nowhere else: in memory, until the tab is closed or
// reloaded. Moving between /join and /desk keeps it. It is never written down.
import type { OpenKey } from '@/lib/exchange/key-file';

let held: OpenKey | null = null;
export const heldKey = (): OpenKey | null => held;
export const holdKey = (key: OpenKey | null): void => { held = key; };

/** What a half-finished sign-up keeps in this browser: the web address and the public key. */
const STARTED = 'emilia-join';
export function started(): { company: string; key: string } | null {
  try {
    const { company, key } = JSON.parse(window.localStorage.getItem(STARTED) ?? 'null') ?? {};
    return typeof company === 'string' && typeof key === 'string' ? { company, key } : null;
  } catch { return null; }
}
export function keepStarted(value: { company: string; key: string } | null): void {
  try {
    if (value) window.localStorage.setItem(STARTED, JSON.stringify({ company: value.company, key: value.key }));
    else window.localStorage.removeItem(STARTED);
  } catch { /* A private window. The page still works while it stays open. */ }
}
