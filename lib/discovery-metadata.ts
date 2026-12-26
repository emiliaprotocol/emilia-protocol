// SPDX-License-Identifier: Apache-2.0
import type { Metadata } from 'next';

type PublicPage = Metadata & {
  title: string;
  description: string;
  alternates: { canonical: string };
};

export function discoveryMetadata(page: PublicPage): Metadata {
  const { title, description, alternates: { canonical } } = page;
  const image = ['/check', '/order', '/join', '/docs/clearinghouse'].includes(canonical)
    ? '/clearinghouse/opengraph-image' : '/opengraph-image';
  return {
    ...page,
    openGraph: { title, description, url: canonical, type: 'website', images: [image] },
    twitter: { card: 'summary_large_image', title, description, images: [image] },
  };
}
