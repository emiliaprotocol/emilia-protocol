// SPDX-License-Identifier: Apache-2.0
/** The clearinghouse is one product on the EMILIA Protocol site, with a bar of its own under the menu. */
export const CLEARINGHOUSE_LINKS: [href: string, label: string][] = [
  ['/check', 'Check an order'],
  ['/fake-orders', 'Known fakes'],
  ['/clearinghouse/how-it-works', 'How it works'],
  ['/clearinghouse/ai-agents', 'For AI agents'],
  ['/clearinghouse/pricing', 'Pricing'],
  ['/docs/clearinghouse', 'Developers'],
];
const PAGES = ['/clearinghouse', '/check', '/join', '/desk', '/order', '/c', '/docs/clearinghouse', '/fake-orders'];
export const isClearinghouse = (path: string): boolean => PAGES.some((page) => path === page || path.startsWith(`${page}/`));
