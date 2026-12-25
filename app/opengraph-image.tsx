// SPDX-License-Identifier: Apache-2.0

import socialCard from './_social/card';

export const alt = 'EMILIA Protocol: Don’t take its word for it. A seal of fine green and gold lines.';
export const size = { width: 1200, height: 630 };
export const contentType = 'image/jpeg';

export default function OpenGraphImage(): Promise<Response> {
  return socialCard('protocol');
}
