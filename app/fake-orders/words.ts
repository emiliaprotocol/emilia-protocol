// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from 'next';

/** A notice's `read` day, such as 2026-12-25, in words: 25 December 2026. */
export const inWords = (day: string): string =>
  new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }).format(new Date(`${day}T12:00:00Z`));

export function pageMetadata(path: string, title: string, description: string): Metadata {
  return {
    title,
    description,
    alternates: { canonical: path },
    openGraph: { title, description, url: `https://www.emiliaprotocol.ai${path}`, type: 'website', images: ['/clearinghouse/opengraph-image'] },
    twitter: { card: 'summary_large_image', title, description, images: ['/twitter-image'] },
  };
}

/** What was typed, as the web address the check page reads: lower case, and only what follows an @. */
export function typedAddress(typed: string): string {
  const text = typed.trim().toLowerCase().replace(/>$/, '');
  return text.slice(text.lastIndexOf('@') + 1).trim();
}
