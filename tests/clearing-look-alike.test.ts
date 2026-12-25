// SPDX-License-Identifier: Apache-2.0
import { domainToASCII } from 'node:url';
import { describe, expect, it } from 'vitest';
import { asked, kept, registrableName, skeletons } from '../lib/clearing/look-alike.js';

const alike = (a: string, b: string) => skeletons(a).some((one) => skeletons(b).includes(one));

describe('web addresses that look alike', () => {
  it('takes the registered name, also under a two-part ending', () => {
    expect(registrableName('orders.acme.co.uk')).toEqual({ registrable: 'acme.co.uk', label: 'acme' });
    expect(registrableName('www2.acme.com')).toEqual({ registrable: 'acme.com', label: 'acme' });
    expect(registrableName('acme.co')).toEqual({ registrable: 'acme.co', label: 'acme' });
  });

  it.each([
    ['northwind.example', 'north-wind.example'], ['northwind.example', 'northvvind.example'], ['modern.example', 'rnodern.example'], ['costco.example', 'c0stc0.example'],
    ['paypal.example', 'paypa1.example'], ['lilco.example', '1i1co.example'], ['sysco.example', '5ysco.example'], ['acme.example', 'acme-orders.example'],
    ['acme.example', 'acme-billing.example'], ['acme.example', 'acmepayments.example'], ['acme.example', 'secure-acme-portal.example'], ['acme.example', 'acme-inc.example'],
    ['acme.example', 'acme-co.example'], ['acme.example', 'acme2024.example'], ['acme.example', 'acme1.example'], ['acme.com', 'acme.net'],
  ])('%s and %s', (a, b) => expect(alike(a, b)).toBe(true));

  it.each([
    ['acme.example', 'apex.example'], ['costco.example', 'cost.example'], ['northwind.example', 'southwind.example'], ['pay.example', 'vendor.example'],
  ])('not %s and %s', (a, b) => expect(alike(a, b)).toBe(false));

  it('keeps a word that is all there is', () => {
    expect(skeletons('supply.example')).toEqual(['supply']);
    expect(skeletons('123.example')).toEqual(['l23']);
  });
});

describe('the forms a member is found by', () => {
  // What the database asks: a shared form in any of the three columns.
  const found = (member: string, other: string) => {
    const [mine, forms] = [kept(member), asked(other)];
    const shared = (a: string[], b: string[]) => a.some((each) => b.includes(each));
    return shared(mine.skeletons, forms.exact) || shared(mine.skeletons, forms.any) || shared(mine.near, forms.near);
  };

  it.each([
    ['harvard.edu', 'harvard-edu.com'], ['arden.com', 'arden-parts.com'], ['bayfield.com', 'bayfeild.com'], ['bayfield.edu', 'bayfield-orders.net'],
    ['acme.com', 'acme.com-orders.net'], ['acme.com', 'acme.com.evil.net'], ['acme.com', 'acme.payments-portal.net'], ['bayfield.com', 'bayfields.com'],
    ['bayfield.com', 'bayfeld.com'], ['bayfield.com', 'bayfiald.com'],
    ['acme.com', 'acme-logistics.com'], ['acme.com', 'my-acme.com'], ['acme.com', 'acme-hq.com'], ['acme.com', 'acmesupplyco.com'], ['acme.com', 'acme.shop-orders.net'],
    ['bayfield.edu', 'bayfieldedu.org'], ['bayfield.edu', 'procurement-bayfieldedu.org'], ['bayfield.edu', 'bayfieldsedu.org'], ['northernu.edu', 'northernsuedu.org'],
    ['northernu.edu', 'northerun-edu.us'], ['northernu.edu', 'northerxnu.org'], ['harvard.edu', 'harvard.us.com'], ['arden.com', 'ardenparts.com'], ['arden.com', 'arden-industrial.com'], ['arden.com', 'arden-supplies.com'], ['northwind.com', 'northwindtrading.com'], ['bayfield.com', 'mybayfielddesk.com'], ['apple.com', 'xn--pple-43d.com'], ['paypal.com', 'xn--pypl-53dc.com'],
  ])('%s is found from %s', (member, other) => expect(found(member, other)).toBe(true));

  it.each([
    ['cost.com', 'costco.com'], ['costco.com', 'cost.com'], ['apple.com', 'maple.com'], ['maple.com', 'apple.com'], ['northwind.com', 'southwind.com'],
    ['sch.com', 'schedu.com'], ['pass.com', 'compass.com'], ['supply.com', 'www.northwind.com'], ['acme.com', 'apex.com'],
  ])('%s is not found from %s', (member, other) => expect(found(member, other)).toBe(false));
});

it('reads an xn-- address the way Node does', () => {
  for (const name of ['аpple', 'pаypаl', 'bücher', 'münchen-ost', 'ελλάδα', 'ａ', '日本語テキスト', 'northwïnd']) {
    const coded = domainToASCII(`${name}.com`).split('.')[0];
    const read = name.normalize('NFKD').replace(/\p{M}/gu, '');
    if (coded.startsWith('xn--')) expect(skeletons(`${coded}.com`)).toEqual(skeletons(`${domainToASCII(`${name}.com`)}`));
    if (/^[a-z-]+$/.test(read)) expect(skeletons(`${coded}.com`)).toEqual(skeletons(`${read}.com`));
  }
});
