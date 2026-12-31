// SPDX-License-Identifier: Apache-2.0
import cbor from 'cbor';

/**
 * Encode a complete CBOR item synchronously by draining the Encoder stream.
 *
 * cbor 10's static encode helpers could read the piped stream before every
 * chunk had arrived on Node 26, returning only the initial type byte. cbor 11
 * reads all of them. The Encoder emits every chunk synchronously for finite
 * in-memory values, and collecting its data events does not depend on either.
 */
export function encodeCborSync(
  value: any,
  { canonical = false }: any = {},
): Buffer {
  const chunks: Buffer[] = [];
  const encoder = new cbor.Encoder({ canonical });
  let failure: any = null;
  encoder.on('data', (chunk) => chunks.push(Buffer.from(chunk)));
  encoder.once('error', (error) => { failure = error; });
  try {
    encoder.pushAny(value);
    encoder.end();
  } catch (error) {
    failure = error;
  }
  if (failure) throw failure;
  const encoded = Buffer.concat(chunks);
  if (encoded.length === 0) throw new TypeError('CBOR encoder produced no bytes');
  return encoded;
}

export function encodeCanonicalCborSync(value: any): Buffer {
  return encodeCborSync(value, { canonical: true });
}
