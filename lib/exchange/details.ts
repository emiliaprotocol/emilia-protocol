// SPDX-License-Identifier: Apache-2.0
/**
 * What a request between two companies is made of: amounts, order numbers and
 * named details. Used on the server, in the browser and in the checker that
 * works without us, so nothing here needs Node.
 */
export interface Money { amount: string; currency: string }
export type FieldType = 'text' | 'number' | 'date' | 'money';
export type Fields = Record<string, { type: FieldType; label: string }>;
export type Details = Record<string, string | number | Money>;

const JOB = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/;
const AMOUNT = /^(0|[1-9][0-9]{0,11})(\.[0-9]{1,4})?$/;
const HIDDEN = /[\p{C}\p{Zl}\p{Zp}]/u; // Control, invisible and direction-changing characters.
const BLANK = /[\p{Default_Ignorable_Code_Point}\u2800]/u; // Characters that show as nothing at all.
const SHOWN = /[^\s\p{Default_Ignorable_Code_Point}\u2800]/u;
export const plain = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
export const only = (value: Record<string, unknown>, keys: string[]) => Object.keys(value).length === keys.length && keys.every((k) => Object.hasOwn(value, k));
export const cleanText = (value: unknown, max: number): value is string => typeof value === 'string' && value.trim() === value && value.length > 0 && value.length <= max && !HIDDEN.test(value) && SHOWN.test(value);

export const isJob = (value: unknown): value is string => typeof value === 'string' && JOB.test(value);
export const isMoney = (value: unknown): value is Money => plain(value) && only(value, ['amount', 'currency'])
  && typeof value.amount === 'string' && AMOUNT.test(value.amount) && typeof value.currency === 'string' && /^[A-Z]{3}$/.test(value.currency);

export const isZero = ({ amount }: Money): boolean => /^[0.]+$/.test(amount);
/** An amount above zero as a person types it: 1200, 1,200 or 1200.50. Null for anything that could be read in two ways, such as 1.200 or 1200,50. */
export function typedMoney(amount: string, currency: string): Money | null {
  const money = { amount: amount.trim().replaceAll(',', ''), currency: currency.trim().toUpperCase() };
  return /^(\d{1,3}(,\d{3})+|\d+)(\.\d{1,2})?$/.test(amount.trim()) && isMoney(money) && !isZero(money) ? money : null;
}
const THREE_DECIMALS = ['BHD', 'IQD', 'JOD', 'KWD', 'LYD', 'OMR', 'TND'];
/** False for an amount like 999.000 USD, which many people read as a thousand times more. */
export const readsOneWay = ({ amount, currency }: Money): boolean => !/^[1-9]\d*\.\d{3}$/.test(amount) || THREE_DECIMALS.includes(currency);
/** Every amount among the details, whatever it is called. */
export const amounts = (details: Record<string, unknown>): Money[] => Object.values(details).filter(isMoney);

export function isFields(value: unknown): value is Fields {
  if (!plain(value)) return false;
  const entries = Object.entries(value);
  // Two labels that look the same would leave a person guessing which is which.
  const labels = entries.map(([, field]) => (plain(field) ? String(field.label).normalize('NFKC').toLowerCase().replace(/\s+/g, ' ') : ''));
  return entries.length >= 1 && entries.length <= 30 && new Set(labels).size === labels.length && entries.every(([name, field]) => /^[a-z][a-z0-9_]{0,39}$/.test(name)
    && plain(field) && only(field, ['type', 'label']) && ['text', 'number', 'date', 'money'].includes(field.type as string) && cleanText(field.label, 100) && !BLANK.test(field.label));
}

const FITS: Record<FieldType, (value: unknown) => boolean> = {
  text: (value) => cleanText(value, 2000),
  number: (value) => typeof value === 'number' && Number.isFinite(value) && Math.abs(value) <= 1e12,
  date: (value) => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) && !Number.isNaN(Date.parse(value)) && new Date(value).toISOString().startsWith(value),
  money: isMoney,
};
/** Null when the details are exactly what the terms ask for. Otherwise the first field that is missing, wrong or unknown. */
export function misfit(fields: Fields, details: Record<string, unknown>): string | null {
  for (const [name, { type }] of Object.entries(fields)) if (!Object.hasOwn(details, name) || !FITS[type](details[name])) return name;
  return Object.keys(details).find((name) => !Object.hasOwn(fields, name)) ?? null;
}

const units = (amount: string): bigint => { const [whole, part = ''] = amount.split('.'); return BigInt(whole + part.padEnd(4, '0')); };
/** Is this sum within that one? Never when the currencies differ. */
export const within = (sum: Money, limit: Money): boolean => sum.currency === limit.currency && units(sum.amount) <= units(limit.amount);
