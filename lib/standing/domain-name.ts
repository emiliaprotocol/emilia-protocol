// SPDX-License-Identifier: Apache-2.0
/** Company web domains, in a file that also runs in a browser. */
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/** Lower-case ASCII host name with at least two labels, or null. */
export function normalizeDomain(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const domain = value.trim().toLowerCase().replace(/\.$/, '').replace(/^www\.(?=[^.]+\.)/, '');
  const labels = domain.split('.');
  if (domain.length < 4 || domain.length > 253 || labels.length < 2 || !labels.every((label) => LABEL.test(label))) return null;
  return /^[0-9]+$/.test(labels.at(-1)!) ? null : domain; // Not an IP address.
}

/** Where a company says things about itself in its own DNS. */
export const recordHost = (domain: string): string => `_emilia.${domain}`;
