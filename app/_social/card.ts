// SPDX-License-Identifier: Apache-2.0
// The share cards. protocol.jpg says "Don’t take its word for it." beside the seal of
// the home page, clearinghouse.jpg says "If it’s really from you, it clears."
// Each is a photograph of its page at 1200 by 630, since a card can draw neither the seal
// nor the headline face. Take a new one when the headline or the seal changes.
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

const PICTURES = {
  protocol: () => readFile(join(process.cwd(), 'app/_social/protocol.jpg')),
  clearinghouse: () => readFile(join(process.cwd(), 'app/_social/clearinghouse.jpg')),
};

export default async function socialCard(card: keyof typeof PICTURES): Promise<Response> {
  return new Response(new Uint8Array(await PICTURES[card]()), { headers: { 'content-type': 'image/jpeg' } });
}
