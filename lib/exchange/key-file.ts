// SPDX-License-Identifier: Apache-2.0
/**
 * A company's private key in a file that only opens with its passphrase. Made in
 * the browser or on the command line of the company itself. We never get it.
 */
import { fromBase64url, toBase64url } from './commitment.js';

/** `notes` is in the key file of an AI agent: it locks the agent's notes so that the company's own key opens them too. */
export interface OpenKey { company: string; key: string; secret: string; notes?: string }
export const MIN_PASSPHRASE = 12;
const VERSION = 'emilia-company-key-v1';

async function lock(passphrase: string, salt: Uint8Array<ArrayBuffer>) {
  const typed = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600_000 }, typed, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
/** The company name and the public key cannot be changed without the passphrase either. */
const cipher = (iv: Uint8Array<ArrayBuffer>, company: string, key: string) => ({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(`${VERSION}\n${company}\n${key}`) });

export async function sealKey({ company, key, secret, notes }: OpenKey, passphrase: string): Promise<string> {
  if (passphrase.length < MIN_PASSPHRASE) throw new Error(`Use at least ${MIN_PASSPHRASE} characters.`);
  const [salt, iv] = [crypto.getRandomValues(new Uint8Array(16)), crypto.getRandomValues(new Uint8Array(12))];
  const sealed = new Uint8Array(await crypto.subtle.encrypt(cipher(iv, company, key), await lock(passphrase, salt), new TextEncoder().encode(notes ? `${secret}\n${notes}` : secret)));
  return `${JSON.stringify({ type: VERSION, note: `Signs requests in the name of ${company}. Keep it like a company stamp.`, company, key, salt: toBase64url(salt), iv: toBase64url(iv), sealed: toBase64url(sealed) }, null, 2)}\n`;
}
export async function openKey(text: string, passphrase: string): Promise<OpenKey> {
  let file: any;
  try { file = JSON.parse(text); } catch { /* Said below. */ }
  if (file?.type !== VERSION) throw new Error('This is not a company key file.');
  try {
    const { company, key } = file;
    const [secret, notes] = new TextDecoder().decode(await crypto.subtle.decrypt(cipher(fromBase64url(file.iv), company, key), await lock(passphrase, fromBase64url(file.salt)), fromBase64url(file.sealed))).split('\n');
    return { company, key, secret, ...(notes && { notes }) };
  } catch { throw new Error('This passphrase does not open that file.'); }
}
