// SPDX-License-Identifier: Apache-2.0
/** What the clearinghouse costs. Every page that names a price or a limit reads it from here. */
export const PLANS = {
  free: { name: 'Free', monthlyUsd: 0, openOrders: 25, bankAccounts: 5 },
  business: { name: 'Business', monthlyUsd: 500, openOrders: 100_000, bankAccounts: 100_000 },
  enterprise: { name: 'Enterprise', monthlyUsd: null, openOrders: null },
} as const;

export const usd = (amount: number): string => `$${amount.toLocaleString('en-US')}`;
export const count = (value: number): string => value.toLocaleString('en-US');

export const FREE_LINE = `Free up to ${PLANS.free.openOrders} open orders and ${PLANS.free.bankAccounts} bank accounts. Checking is always free.`;
