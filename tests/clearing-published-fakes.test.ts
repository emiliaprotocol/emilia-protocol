// SPDX-License-Identifier: Apache-2.0
// The addresses that organizations published as fakes, and the real address a fake is built to copy.
import { describe, expect, it, vi } from 'vitest';
import { standsFor } from '../lib/clearing/odd-address.js';
import { noticeOf, NOTICES, PUBLISHED_FAKES, publishedFake } from '../lib/clearing/published-fakes.js';
import { realBehind } from '../lib/clearing/service.js';

describe('the address a fake stands for', () => {
  it.each([
    ['westernu-edu.org', 'westernu.edu'], ['westernu-edu.us', 'westernu.edu'], ['westernu-edu.net', 'westernu.edu'], ['westernu-edu.com', 'westernu.edu'],
    ['procurement-westernuedu.org', 'westernu.edu'], ['stonybrook-edu.org', 'stonybrook.edu'], ['purchasingutah-edu.com', 'utah.edu'],
    ['nara-gov.org', 'nara.gov'], ['nara-gov.us', 'nara.gov'],
    ['bathac.co.uk', 'bath.ac.uk'], ['bathac-edu.co.uk', 'bath.ac.uk'], ['bathac-procurement.co.uk', 'bath.ac.uk'],
    ['bradfordac.co.uk', 'bradford.ac.uk'], ['yorkac.co.uk', 'york.ac.uk'], ['nottingham-ac.co.uk', 'nottingham.ac.uk'],
  ])('%s copies %s', (fake, real) => {
    const found = standsFor(fake);
    expect(found).toContain(real);
    expect(found.length).toBeLessThanOrEqual(4);
    expect(found).not.toContain(fake);
  });
  it.each(['westernu.edu', 'procurement.westernu.edu', 'bath.ac.uk', 'schedu.com', 'almanac.com', 'gatech.edu', 'acme.com', 'northwind.example'])('%s copies nothing', (address) => {
    expect(standsFor(address)).toEqual([]);
  });
});

describe('looking whether that address is there', () => {
  it('takes the first one that has name servers', async () => {
    const resolve = vi.fn(async (name: string) => {
      if (name !== 'utah.edu') throw Object.assign(new Error('no such name'), { code: 'ENOTFOUND' });
      return ['ns1.utah.edu'];
    });
    expect(await realBehind('purchasingutah-edu.com', resolve)).toBe('utah.edu');
    expect(resolve.mock.calls.map(([name]) => name)).toEqual(['purchasingutah.edu', 'utah.edu']);
  });
  it('gives none, and no error, when none is there or nobody can tell', async () => {
    expect(await realBehind('westernu-edu.org', async () => [])).toBeNull();
    expect(await realBehind('westernu-edu.org', async () => { throw new Error('time is up'); })).toBeNull();
    expect(await realBehind('westernu-edu.org', () => { throw new Error('no resolver'); })).toBeNull();
    const resolve = vi.fn(async () => ['ns']);
    expect(await realBehind('acme.com', resolve)).toBeNull();
    expect(resolve).not.toHaveBeenCalled();
  });
});

describe('what organizations published', () => {
  it('finds a listed fake, also a name under it, and leaves the real address alone', () => {
    expect(publishedFake('westernu-edu.org')).toMatchObject({ address: 'westernu-edu.org', notice: { real: 'westernu.edu' } });
    expect(publishedFake('mail.westernu-edu.org')?.address).toBe('westernu-edu.org');
    expect(publishedFake('westernu.edu')).toBeNull();
  });
  it('finds the notice of a real address, and of a name under it', () => {
    expect(noticeOf('bath.ac.uk')?.real).toBe('bath.ac.uk');
    expect(noticeOf('purchasing.bath.ac.uk')?.real).toBe('bath.ac.uk');
    expect(noticeOf('bathac.co.uk')).toBeNull();
  });
  it('is kept clean', () => {
    const real = NOTICES.map((notice) => notice.real);
    const fakes = NOTICES.flatMap((notice) => notice.fakes);
    expect(new Set(fakes).size).toBe(fakes.length);
    expect(new Set(real).size).toBe(real.length);
    expect(PUBLISHED_FAKES).toHaveLength(fakes.length);
    expect(fakes.filter((fake) => real.includes(fake))).toEqual([]);
    for (const address of [...real, ...fakes]) {
      expect(address).toBe(address.toLowerCase());
      expect(address).not.toContain('@');
    }
    for (const notice of NOTICES) expect(notice.source).toMatch(/^https:\/\//);
    for (const fake of fakes) expect(fake).not.toMatch(/(gmail|outlook|hotmail|yahoo)\.com$/);
  });
});
