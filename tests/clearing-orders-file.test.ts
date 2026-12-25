// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest';
import { decodeFile, findColumns, MAX_ROWS, readAccounts, readAmount, readOrders, readTable } from '../lib/clearing/orders-file';

const lines = (text: string) => { const table = readTable(text); if (table.ok === false) throw new Error(table.why); return table.lines; };
const read = (text: string, currency = 'USD') => { const l = lines(text); return readOrders(l, findColumns(l, 'order'), currency); };
const accounts = (text: string) => { const l = lines(text); return readAccounts(l, findColumns(l, 'account')); };

describe('reading the file', () => {
  it('reads a BOM, Windows line ends, quoted fields and commas inside amounts', () => {
    const { good, problems } = read('﻿PO Number,Total,Ship to ZIP,Vendor\r\nPO-1042,"$18,400.00",02138,"Arden Parts, Inc."\r\nPO-1043,"9,500",10001-1234,"The ""best"" one"\r\n');
    expect(problems).toEqual([]);
    expect(good.map((o) => [o.number, o.total.amount, o.total.currency, o.postcode, o.supplier])).toEqual([
      ['PO-1042', '18400.00', 'USD', '02138', 'Arden Parts, Inc.'], ['PO-1043', '9500', 'USD', '10001-1234', 'The "best" one'],
    ]);
    expect(good[0].facts).toEqual({ kind: 'order', number: '1042', total: { amount: '18400', currency: 'USD' }, postcode: '02138' });
  });
  it('reads semicolons and tabs, and keeps row numbers as the spreadsheet shows them', () => {
    expect(read('Order number;Amount;Currency\n7;1200.50;EUR', '').good[0].total).toEqual({ amount: '1200.50', currency: 'EUR' });
    const pasted = read('PO #\tOrder total\n\n\t\nA-1\t$1,200.00\nA-2\tbad\n');
    expect(pasted.good.map((o) => o.row)).toEqual([4]);
    expect(pasted.problems).toEqual([{ row: 5, why: 'bad is not an amount we can read. Write it like 1200.00.' }]);
  });
  it('finds columns by heading whatever their order, past a title row', () => {
    const l = lines('Open purchase orders\nUnit price,Vendor,Order Total,Zip,PO No.\n5,Arden,100.00,02138,88');
    expect(findColumns(l, 'order')).toEqual({ header: 1, columns: { total: 2, supplier: 1, postcode: 3, number: 4 } });
    expect(readOrders(l, findColumns(l, 'order'), 'USD').good[0].number).toBe('88');
  });
  it('finds columns by content when there are no headings', () => {
    const l = lines('PO-1,$500.00,USD,02138\nPO-2,$900.00,USD,10001');
    expect(findColumns(l, 'order')).toEqual({ header: null, columns: { number: 0, total: 1, currency: 2, postcode: 3 } });
  });
  it('finds columns by content when headings are unfamiliar', () => {
    expect(findColumns(lines('Ref,Sum\nPO-1,500\nPO-2,900'), 'order').columns).toEqual({ number: 0, total: 1 });
  });
  it('says when a quote never closes, when there is nothing, and when there is too much', () => {
    expect(readTable('a,b\n"c,d\n')).toEqual({ ok: false, why: expect.stringContaining('row 2') });
    expect(readTable('\r\n\r\n').ok).toBe(false);
    const many = `PO,Total\n${Array.from({ length: MAX_ROWS + 20 }, (_, i) => `${i + 1},5`).join('\n')}`;
    expect(readTable(many)).toEqual({ ok: false, why: expect.stringContaining('5,000') });
  });
  it('refuses an unquoted thousands comma instead of signing the wrong amount', () => {
    const { good, problems } = read('PO,Total\nA1,1,200\nA2,900');
    expect(good.map((o) => o.number)).toEqual(['A2']);
    expect(problems[0].why).toContain('more columns');
  });
});

describe('amounts', () => {
  it.each([['$18,400.00', '18400.00', 'USD'], ['18400', '18400', 'USD'], ['USD 1,200.5', '1200.5', 'USD'], ['500 eur', '500', 'EUR'], ['€500', '500', 'EUR'], ['£1,000', '1000', 'GBP'], ['US$5', '5', 'USD']])('reads %s', (written, amount, currency) => {
    expect(readAmount(written, '', currency === 'USD' || written === '€500' || written === '£1,000' ? 'USD' : '')).toEqual({ amount, currency });
  });
  it.each(['1.200,00', '1200,50', '1.200', '18 400', "1'200.00"])('refuses %s as unclear', (written) => {
    expect(readAmount(written, '', 'EUR')).toEqual({ why: expect.stringContaining('two ways') });
  });
  it.each(['-5', '(5.00)', '0', '0.00', '', 'free', '12abc', '1.23E+11', '12.345.6'])('refuses %s', (written) => {
    expect(readAmount(written, '', 'USD')).toHaveProperty('why');
  });
  it('refuses a sign or code that disagrees with the currency', () => {
    expect(readAmount('€500', 'USD', '')).toHaveProperty('why');
    expect(readAmount('$500', 'EUR', '')).toHaveProperty('why');
    expect(readAmount('500 EUR', 'USD', '')).toHaveProperty('why');
    expect(readAmount('$500', 'CAD', '')).toEqual({ amount: '500', currency: 'CAD' });
    expect(readAmount('500', '$', 'USD')).toHaveProperty('why');
    expect(readAmount('500', '', '')).toEqual({ why: expect.stringContaining('No currency') });
  });
  it('takes the currency column over the one for the whole file', () => {
    expect(read('PO,Total,Currency\n1,5,GBP\n2,5,', 'USD').good.map((o) => o.total.currency)).toEqual(['GBP', 'USD']);
  });
});

describe('rows', () => {
  it('counts a repeated row once and points out a number used twice', () => {
    const { good, repeats, notes } = read('PO,Total\nPO-9,100\n#9,100.00\n9,200');
    expect(good).toHaveLength(2);
    expect(repeats).toEqual([{ row: 3, why: 'Same as row 2.' }]);
    expect(notes[0]).toMatchObject({ row: 4 });
  });
  it('treats formulas as text and does not read them', () => {
    const { good, problems } = read('PO,Total,Vendor\n=1+1,5,x\nA1,=SUM(A1),x\nA2,5,=HYPERLINK("x")');
    expect(good.map((o) => o.supplier)).toEqual(['=HYPERLINK("x")']);
    expect(problems.map((p) => p.row)).toEqual([2, 3]);
  });
  it('refuses what a spreadsheet damaged', () => {
    expect(read('PO,Total,Zip\n1.2E+15,5,02138\n1042.0,5,02138\n7,5,2138').problems.map((p) => p.row)).toEqual([2, 3, 4]);
    expect(read('PO,Total,Zip\n7,5,021381234').good[0].postcode).toBe('02138');
    expect(read('PO,Total,Currency,Zip\n7,5,AUD,2000').good[0].postcode).toBe('2000');
  });
});

describe('bank accounts', () => {
  it('reads accounts with routing numbers and IBANs', () => {
    const { good, problems } = accounts('Account number,Routing number,Name\n000123456789,021000021,Main\nGB82 WEST 1234 5698 7654 32,,Pounds\n12345,,x\n999999999,21000021,y');
    expect(good.map((a) => a.facts)).toEqual([{ kind: 'account', account: '000123456789', bank: '021000021' }, { kind: 'account', account: 'GB82WEST12345698765432', bank: null }]);
    expect(problems.map((p) => p.row)).toEqual([4, 5]);
  });
  it('finds the columns with no headings', () => {
    expect(findColumns(lines('000123456789\t021000021'), 'account').columns).toEqual({ bank: 1, account: 0 });
  });
});

describe('the bytes of a file', () => {
  const bytes = (...n: number[]) => new Uint8Array(n);
  it('names an Excel file and a PDF', () => {
    expect(decodeFile(bytes(0x50, 0x4b, 3, 4))).toEqual({ ok: false, why: expect.stringContaining('Excel') });
    expect(decodeFile(bytes(0x25, 0x50, 0x44, 0x46))).toEqual({ ok: false, why: expect.stringContaining('PDF') });
  });
  it('reads UTF-8, UTF-16 and Windows-1252', () => {
    expect(decodeFile(new TextEncoder().encode('£5'))).toEqual({ ok: true, text: '£5' });
    expect(decodeFile(bytes(0xa3, 0x35))).toEqual({ ok: true, text: '£5' });
    expect(decodeFile(bytes(0xff, 0xfe, 0x35, 0))).toEqual({ ok: true, text: '5' });
  });
});
