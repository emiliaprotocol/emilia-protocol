// SPDX-License-Identifier: Apache-2.0
/**
 * Before a page's program runs, the browser would send a form itself, with
 * everything that was typed in the address. On these pages that can be a
 * passphrase, a company key or an order. So no button works before then.
 */
import { createElement, type ComponentType } from 'react';
import { renderToString } from 'react-dom/server';
import { expect, it } from 'vitest';
import { Account } from '../app/company/account.js';
import AcceptPage from '../app/company/accept/AcceptPage.js';
import OrderPage from '../app/order/OrderPage.js';
import SignPage from '../app/sign/SignPage.js';

const PAGES: Record<string, [ComponentType<any>, object]> = { sign: [SignPage, {}], order: [OrderPage, {}], accept: [AcceptPage, {}], company: [Account, { onReady: () => undefined }] };
it.each(Object.keys(PAGES))('sends nothing from the %s page before its program runs', (name) => {
  const [page, props] = PAGES[name];
  const html = renderToString(createElement(page, props));
  const forms = [...html.matchAll(/<form[^]*?<\/form>/g)].map(([form]) => form);
  if (name !== 'accept') expect(forms.length).toBeGreaterThan(0);
  for (const form of forms) {
    const sending = [...form.matchAll(/<button[^>]*>/g)].map(([button]) => button).filter((button) => !button.includes('type="button"'));
    expect(sending.length).toBeGreaterThan(0);
    for (const button of sending) expect(button).toMatch(/ disabled=""/);
  }
});
