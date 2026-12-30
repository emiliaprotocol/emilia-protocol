// SPDX-License-Identifier: Apache-2.0
//
// Test support, not published with the package: a local time-stamping authority
// that stamps any digest at any time. The tokens are RFC 3161 TimeStampTokens
// (CMS SignedData with signed attributes, ECDSA P-256 with SHA-256), so tests
// can stamp the digests of receipts they build at run time. The conformance
// vectors in conformance/vectors/timestamp-proof.v1.json come from openssl.
import crypto from 'node:crypto';

const SEQUENCE = 0x30;
const SET = 0x31;
const INTEGER = 0x02;
const OCTET_STRING = 0x04;
const GENERALIZED_TIME = 0x18;
const CONTEXT_0 = 0xa0;

function der(tag, ...parts) {
  const body = Buffer.concat(parts);
  const length = body.length < 0x80 ? [body.length]
    : body.length < 0x100 ? [0x81, body.length]
      : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

function oid(dotted) {
  const [first, second, ...rest] = dotted.split('.').map(Number);
  const bytes = [first * 40 + second];
  for (const arc of rest) {
    const groups = [arc & 0x7f];
    for (let n = Math.floor(arc / 128); n > 0; n = Math.floor(n / 128)) groups.unshift((n & 0x7f) | 0x80);
    bytes.push(...groups);
  }
  return der(0x06, Buffer.from(bytes));
}

const integer = (n) => der(INTEGER, Buffer.from([n]));
const SHA256 = der(SEQUENCE, oid('2.16.840.1.101.3.4.2.1'));
const ECDSA_WITH_SHA256 = der(SEQUENCE, oid('1.2.840.10045.4.3.2'));
const SIGNED_DATA = oid('1.2.840.113549.1.7.2');
const CT_TST_INFO = oid('1.2.840.113549.1.9.16.1.4');
const ATTR_CONTENT_TYPE = oid('1.2.840.113549.1.9.3');
const ATTR_MESSAGE_DIGEST = oid('1.2.840.113549.1.9.4');

/**
 * @returns {{ publicKey: string, stamp(digest: string, time: string): string }}
 *   `publicKey` is the key to pin (SPKI DER, base64). `stamp` takes a SHA-256
 *   digest ("sha256:<hex>" or bare hex) and an instant like
 *   "2026-06-15T10:00:00Z", and returns the token (DER, base64).
 */
export function createTestTsa() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    stamp(digest, time) {
      const imprint = Buffer.from(String(digest).replace(/^sha256:/, ''), 'hex');
      const tstInfo = der(
        SEQUENCE,
        integer(1),
        oid('1.2.3.4.1'),
        der(SEQUENCE, SHA256, der(OCTET_STRING, imprint)),
        integer(1),
        der(GENERALIZED_TIME, Buffer.from(time.replace(/[-:T]/g, ''), 'latin1')),
      );
      const attributes = Buffer.concat([
        der(SEQUENCE, ATTR_CONTENT_TYPE, der(SET, CT_TST_INFO)),
        der(SEQUENCE, ATTR_MESSAGE_DIGEST, der(SET, der(OCTET_STRING, crypto.createHash('sha256').update(tstInfo).digest()))),
      ]);
      // RFC 5652 section 5.4: the signature covers the attributes as a SET.
      const signature = crypto.sign('sha256', der(SET, attributes), privateKey);
      const signerInfo = der(
        SEQUENCE,
        integer(1),
        der(SEQUENCE, der(SEQUENCE), integer(1)),
        SHA256,
        der(CONTEXT_0, attributes),
        ECDSA_WITH_SHA256,
        der(OCTET_STRING, signature),
      );
      return der(
        SEQUENCE,
        SIGNED_DATA,
        der(CONTEXT_0, der(
          SEQUENCE,
          integer(3),
          der(SET, SHA256),
          der(SEQUENCE, CT_TST_INFO, der(CONTEXT_0, der(OCTET_STRING, tstInfo))),
          der(SET, signerInfo),
        )),
      ).toString('base64');
    },
  };
}
