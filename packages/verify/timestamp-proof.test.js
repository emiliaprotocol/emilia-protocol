// SPDX-License-Identifier: Apache-2.0
// Generated from timestamp-proof.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
//
// verifyTimestampProof() test. The happy-path vectors are REAL RFC 3161
// TimeStampTokens minted locally with `openssl ts` (RSA/SHA-256, CMS SignedData
// with the RFC 5652 signed-attributes form: contentType + messageDigest +
// signingCertificateV2). This exercises the full parse-and-verify path against a
// standards-conformant token, not a mock. The signer's SPKI DER (the pinned key)
// and a second, unrelated valid RSA SPKI (the "wrong pin") are embedded so the
// test is self-contained and reproducible offline.
//
// Provenance of the vectors (so a maintainer can regenerate them):
//   openssl req -new -newkey rsa:2048 -keyout tsa.key -nodes -x509 -days 3650 \
//     -subj "/CN=EP Test TSA/O=EMILIA Test" \
//     -addext "extendedKeyUsage=critical,timeStamping" -out tsa.crt
//   printf 'emilia-protocol checkpoint root test' > data.txt
//   openssl ts -query -data data.txt -sha256 -no_nonce -out req.tsq
//   openssl ts -reply -queryfile req.tsq -signer tsa.crt -inkey tsa.key -token_out -out token.der
//   (TOKEN1 covers SHA-256(data.txt) = DIGEST1; TOKEN2 covers a different file = DIGEST2)
//
// PATHS EXERCISED (each asserted below):
//   accept:  authentic, pinned, RSA-SHA256, signed-attrs, digest match, genTime extracted
//   accept:  pinned key supplied as array and as { id: key } object map
//   accept:  expectedDigest given as "sha256:<hex>", bare hex, and raw Buffer
//   accept:  signed attribute with a UUID-based type, and ECDSA with SHA-256,
//            SHA-384 and SHA-512 (minted in the test)
//   refuse:  missing_token, missing_or_malformed_expected_digest, unpinned_tsa,
//            digest_mismatch, bad_signature (wrong valid key), bad_signature
//            (tampered token), bad_signature (ECDSA algorithm fields that name
//            different hashes), unparseable_token (garbage + non-token DER,
//            out-of-range lengths and tags, elements that run past their parent,
//            malformed signed attributes, messageImprint and genTime),
//            not_signed_data (well-formed ContentInfo, wrong content OID)
//
// NOT exercised by a live vector (documented boundary, refused by construction):
//   RSASSA-PSS, multi-signer tokens, no-signed-attrs tokens (openssl always
//   emits signed attributes). The parser supports the no-signed-attrs shape
//   (signature directly over eContent); it remains covered by code review + the
//   structural refusals, not a mint.
import { test } from 'node:test';
import assert from 'node:assert';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { verifyTimestampProof, TIMESTAMP_PROOF_ALG } from './timestamp-proof.js';
const V = {
    DIGEST1: '8c554d22ef5028ca8314bcae8f6bd6b1d1b8717f366be3b582fbac3ec1a4b0bb',
    DIGEST2: '6636484c254cc7ec97be06d43f687d6e7cfbd9e188807b44b6c1253f70bbcd7f',
    GEN_TIME: '2026-07-06T03:54:49Z',
    TOKEN1: 'MIIC6wYJKoZIhvcNAQcCoIIC3DCCAtgCAQMxDzANBglghkgBZQMEAgEFADCBpwYLKoZIhvcNAQkQAQSggZcEgZQwgZECAQEGBCoDBAEwMTANBglghkgBZQMEAgEFAAQgjFVNIu9QKMqDFLyuj2vWsdG4cX82a+O1gvusPsGksLsCAQIYDzIwMjYwNzA2MDM1NDQ5WjAKAgEBgAIB9IEBZAEB/6AwpC4wLDEUMBIGA1UEAwwLRVAgVGVzdCBUU0ExFDASBgNVBAoMC0VNSUxJQSBUZXN0MYICFjCCAhICAQEwRDAsMRQwEgYDVQQDDAtFUCBUZXN0IFRTQTEUMBIGA1UECgwLRU1JTElBIFRlc3QCFApPxUFPArNHXcoEjcCGW8713Ip8MA0GCWCGSAFlAwQCAQUAoIGkMBoGCSqGSIb3DQEJAzENBgsqhkiG9w0BCRABBDAcBgkqhkiG9w0BCQUxDxcNMjYwNzA2MDM1NDQ5WjAvBgkqhkiG9w0BCQQxIgQgAal5/9QEFRIYpPzNpW+Y499A9LzP0OEs1nyu3ImgSNYwNwYLKoZIhvcNAQkQAi8xKDAmMCQwIgQgXypn8plPJ9pykPrEQFWOZ0ApgZP47wX1qBov7/hNFFowDQYJKoZIhvcNAQEBBQAEggEAEpJbOrSfII6AE3p9ewZAQgSwV6dKLTxMPu5rge7HCPHlbCTdhSV+jjlNK2F9RUdB4DqYRGvPzbu+mMRzFIXAGBEnePPwPUjuQWmlqczR8TN7fkEAWsFGmskrL4MVwaNIjhyFrRkVWpYMzdGV3Xduufq3q5XUPRxnASRa/0ZflOCblb3qhgHasSsc4R6gMjO4SonRibmDUVSjId4igSSQsxn5ekrsJ7IxN9vuoERaCj03rLh1Tp/6M9wT34eyke0IfjaOLVrfjWDKPrSmT++Jbgt6aWsXNHaLNcIEE4JUGgfziNcV74eIqGUHQRZRmo57noEAmz7dzQoZmG6cxt1gLw==',
    TOKEN2: 'MIIC6wYJKoZIhvcNAQcCoIIC3DCCAtgCAQMxDzANBglghkgBZQMEAgEFADCBpwYLKoZIhvcNAQkQAQSggZcEgZQwgZECAQEGBCoDBAEwMTANBglghkgBZQMEAgEFAAQgZjZITCVMx+yXvgbUP2h9bnz72eGIgHtEtsElP3C7zX8CAQMYDzIwMjYwNzA2MDM1NTIwWjAKAgEBgAIB9IEBZAEB/6AwpC4wLDEUMBIGA1UEAwwLRVAgVGVzdCBUU0ExFDASBgNVBAoMC0VNSUxJQSBUZXN0MYICFjCCAhICAQEwRDAsMRQwEgYDVQQDDAtFUCBUZXN0IFRTQTEUMBIGA1UECgwLRU1JTElBIFRlc3QCFApPxUFPArNHXcoEjcCGW8713Ip8MA0GCWCGSAFlAwQCAQUAoIGkMBoGCSqGSIb3DQEJAzENBgsqhkiG9w0BCRABBDAcBgkqhkiG9w0BCQUxDxcNMjYwNzA2MDM1NTIwWjAvBgkqhkiG9w0BCQQxIgQgrhFtUo93Tot0QWqbJtHyiTZQBQ8KmaL1CvSni1HkbIIwNwYLKoZIhvcNAQkQAi8xKDAmMCQwIgQgXypn8plPJ9pykPrEQFWOZ0ApgZP47wX1qBov7/hNFFowDQYJKoZIhvcNAQEBBQAEggEAq0NWMcCH31UgzdO1rZnz94xfvbUQdaIGgi1bhUDYa+LigwmWLUvFtZ3ep7UT4Udu7IdbC/Y2bmPRvmaQjjkkgme2WvPH9FyP+EkwEr2VOND7k099iavOyD9L3fF6OeJFAEJOxB0FMDbz1BnRXSm2XuwKoNRGUCfRF6bRN9olJC7NU+Yny0GEVQ+aTijGYRKIWrJEOZpAHN4UgQBFH4O5qKtAJ7cFQlTxESVBvS2fHWuRdFzxHQm+9KI5wIZ3FjIHqSxE+HXB4Y652PZ1FAVXv1DnvKFnRRBGuQrlEEiQGhGgRbZURNQpHveUHGMsDsY05YIYzcMV8T0/SsLsJhbPYQ==',
    TOKEN1_TAMPERED: 'MIIC6wYJKoZIhvcNAQcCoIIC3DCCAtgCAQMxDzANBglghkgBZQMEAgEFADCBpwYLKoZIhvcNAQkQAQSggZcEgZQwgZECAQEGBCoDBAEwMTANBglghkgBZQMEAgEFAAQgjFVNIu9QKMqDFLyuj2vWsdG4cX82a+O1gvusPsGksLsCAQIYDzIwMjYwNzA2MDM1NDQ5WjAKAgEBgAIB9IEBZAEB/6AwpC4wLDEUMBIGA1UEAwwLRVAgVGVzdCBUU0ExFDASBgNVBAoMC0VNSUxJQSBUZXN0MYICFjCCAhICAQEwRDAsMRQwEgYDVQQDDAtFUCBUZXN0IFRTQTEUMBIGA1UECgwLRU1JTElBIFRlc3QCFApPxUFPArNHXcoEjcCGW8713Ip8MA0GCWCGSAFlAwQCAQUAoIGkMBoGCSqGSIb3DQEJAzENBgsqhkiG9w0BCRABBDAcBgkqhkiG9w0BCQUxDxcNMjYwNzA2MDM1NDQ5WjAvBgkqhkiG9w0BCQQxIgQgAal5/9QEFRIYpPzNpW+Y499A9LzP0OEs1nyu3ImgSNYwNwYLKoZIhvcNAQkQAi8xKDAmMCQwIgQgXypn8plPJ9pykPrEQFWOZ0ApgZP47wX1qBov7/hNFFowDQYJKoZIhvcNAQEBBQAEggEAEpJbOrSfII6AE3p9ewZAQgSwV6dKLTxMPu5rge7HCPHlbCTdhSV+jjlNK2F9RUdB4DqYRGvPzbu+mMRzFIXAGBEnePPwPUjuQWmlqczR8TN7fkEAWsFGmskrL4MVwaNIjhyFrRkVWpYMzdGV3Xduufq3q5XUPRxnASRa/0ZflOCblb3qhgHasSsc4R6gMjO4SonRibmDUVSjId4igSSQsxn5ekrsJ7IxN9vuoERaCj03rLh1Tp/6M9wT34eyke0IfjaOLVrfjWDKPrSmT++Jbgt6aWsXNHaLNcIEE4JUGgfziNcV74eIqGUHQRZRmo57noEAmz7dzQoZmG5jxt1gLw==',
    SIGNER_SPKI: 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtqo1wQcRsO9Cdm1fsyL7Cbi+rpgg4ayBykXrDy+P2Irj/0qiudo2D9SCjCB1dHAdgPSzAJ52GI16iP7WxRlL0SDEJE1XIE5qjy9YKZzGZjXBuuE4paD4k9Zna7bDoCYbxdTVN1NMJ4OGkC4BjV9Pte2h+4DnNziMdA0bqCeXMQlD87d64+AejpUtA2ed5RhClhyf8oEXjlFAEFDvgVY74N5lDzNBcUDnNHfpl8/S5XPfAl1y3IV++sEnwtgZA+uYnuIzcuyv9E+MT1/CvuFBkmgB4hJIsEhrK2TkR7LesHgP4Hq4TQ3CKsHvlymcteUfySwTCYgehoOWGxR0pVb7+wIDAQAB',
    OTHER_SPKI: 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0FywTQRuaag9edMFvNLt/zmcA00akTynIoeRqxo6lIEiRRjMg/ociI/py+p3c4AamtOMs03qQBV/hrp6e4dySZYsKt6XPymXMf7+W1l8PEOn7lBjy/9lFVIcSedsvbii185S4Vx0WuWMZ6dIx/Iq9ngWV8agaJTEKg+Kfo3HHb/Rb0t7O5KDUFXUj8g4RrQpS9MgWFOmhbcX3zqw4SXkWjFH3bbyH4tLg/9OqOkYLtkFH+nMOHmx0zJbx9ROWkEUKTc+vdRiPXIaPi8VJ4RU2SXKAVXJ/NjkxOlxrSdYmvkWsv0CA6XARZ5iJ60r6t5ZDDciKlZYhc2kaQYQeTmIzwIDAQAB',
};
// ── ACCEPT ────────────────────────────────────────────────────────────────
test('exports the RFC3161 algorithm identifier', () => {
    assert.strictEqual(TIMESTAMP_PROOF_ALG, 'RFC3161');
});
test('accepts an authentic, pinned RFC 3161 token over the expected digest', () => {
    const r = verifyTimestampProof(V.TOKEN1, 'sha256:' + V.DIGEST1, V.SIGNER_SPKI);
    assert.strictEqual(r.verified, true, r.reason);
    assert.strictEqual(r.gen_time, V.GEN_TIME);
    assert.match(r.tsa_key_id, /^sha256:[0-9a-f]{64}$/);
    assert.strictEqual(r.reason, undefined);
});
test('accepts a second token bound to a different digest (imprint binds per-token)', () => {
    const r = verifyTimestampProof(V.TOKEN2, 'sha256:' + V.DIGEST2, V.SIGNER_SPKI);
    assert.strictEqual(r.verified, true, r.reason);
});
test('accepts when pinned keys are supplied as an array (one correct key present)', () => {
    const r = verifyTimestampProof(V.TOKEN1, 'sha256:' + V.DIGEST1, [V.OTHER_SPKI, V.SIGNER_SPKI]);
    assert.strictEqual(r.verified, true, r.reason);
});
test('accepts when pinned keys are supplied as an { id: key } object map', () => {
    const r = verifyTimestampProof(V.TOKEN1, 'sha256:' + V.DIGEST1, { alt: V.OTHER_SPKI, tsa: V.SIGNER_SPKI });
    assert.strictEqual(r.verified, true, r.reason);
});
test('accepts the expected digest as bare hex and as a raw Buffer', () => {
    const bare = verifyTimestampProof(V.TOKEN1, V.DIGEST1, V.SIGNER_SPKI);
    assert.strictEqual(bare.verified, true, bare.reason);
    const buf = verifyTimestampProof(V.TOKEN1, Buffer.from(V.DIGEST1, 'hex'), V.SIGNER_SPKI);
    assert.strictEqual(buf.verified, true, buf.reason);
});
// ── REFUSE (each with its distinct reason string) ───────────────────────────
test('refuses a missing token (fail-closed)', () => {
    for (const bad of [undefined, null, '', '   ']) {
        const r = verifyTimestampProof(bad, 'sha256:' + V.DIGEST1, V.SIGNER_SPKI);
        assert.strictEqual(r.verified, false);
        assert.strictEqual(r.reason, 'missing_token');
        assert.strictEqual(r.gen_time, null);
        assert.strictEqual(r.tsa_key_id, null);
    }
});
test('refuses a missing or malformed expected digest', () => {
    for (const bad of ['', undefined, 'sha256:xyz', 'sha256:' + 'a'.repeat(10)]) {
        const r = verifyTimestampProof(V.TOKEN1, bad, V.SIGNER_SPKI);
        assert.strictEqual(r.verified, false);
        assert.strictEqual(r.reason, 'missing_or_malformed_expected_digest');
    }
});
test('refuses an unpinned TSA (empty / absent trust set)', () => {
    for (const bad of [undefined, null, [], {}]) {
        const r = verifyTimestampProof(V.TOKEN1, 'sha256:' + V.DIGEST1, bad);
        assert.strictEqual(r.verified, false);
        assert.strictEqual(r.reason, 'unpinned_tsa');
    }
});
test('refuses an unloadable pinned key as unpinned_tsa (fail-closed, no trust anchor survives)', () => {
    // A truncated/garbage "key" fails to load; the pinned set is then empty.
    const r = verifyTimestampProof(V.TOKEN1, 'sha256:' + V.DIGEST1, 'not-a-real-spki-key');
    assert.strictEqual(r.verified, false);
    assert.strictEqual(r.reason, 'unpinned_tsa');
});
test('refuses a token whose messageImprint is not the expected digest', () => {
    const r = verifyTimestampProof(V.TOKEN1, 'sha256:' + V.DIGEST2, V.SIGNER_SPKI);
    assert.strictEqual(r.verified, false);
    assert.strictEqual(r.reason, 'digest_mismatch');
});
test('refuses a token signed by a different (valid) key than the pinned one', () => {
    const r = verifyTimestampProof(V.TOKEN1, 'sha256:' + V.DIGEST1, V.OTHER_SPKI);
    assert.strictEqual(r.verified, false);
    assert.strictEqual(r.reason, 'bad_signature');
});
test('refuses a token with a tampered signature under the correct pinned key', () => {
    const r = verifyTimestampProof(V.TOKEN1_TAMPERED, 'sha256:' + V.DIGEST1, V.SIGNER_SPKI);
    assert.strictEqual(r.verified, false);
    assert.strictEqual(r.reason, 'bad_signature');
});
test('refuses unparseable DER (garbage bytes)', () => {
    const r = verifyTimestampProof('!!!!not base64 at all????', 'sha256:' + V.DIGEST1, V.SIGNER_SPKI);
    assert.strictEqual(r.verified, false);
    assert.strictEqual(r.reason, 'unparseable_token');
});
test('refuses a well-formed ContentInfo whose contentType OID is not signedData', () => {
    // SEQUENCE { OID 1.2.840.113549.1.7.1 (pkcs7-data), [0] {} } — valid DER,
    // valid ContentInfo shape, but NOT a SignedData -> distinct not_signed_data.
    const dataOid = Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
    const explicit0 = Buffer.from([0xa0, 0x00]);
    const body = Buffer.concat([dataOid, explicit0]);
    const der = Buffer.concat([Buffer.from([0x30, body.length]), body]);
    const r = verifyTimestampProof(der.toString('base64'), 'sha256:' + V.DIGEST1, V.SIGNER_SPKI);
    assert.strictEqual(r.verified, false);
    assert.strictEqual(r.reason, 'not_signed_data');
});
// TOKEN1 with bytes written over the start of its first signed attribute.
function withSignedAttribute(hex) {
    const token = Buffer.from(V.TOKEN1, 'base64');
    const header = token.indexOf(Buffer.from('a081a4301a', 'hex'));
    assert.notStrictEqual(header, -1);
    token.write(hex, header + 3, 'hex');
    return token;
}
// A ContentInfo with the given body, in the header form TOKEN1 uses.
function contentInfo(...body) {
    const length = Buffer.alloc(2);
    length.writeUInt16BE(Buffer.concat(body).length);
    return Buffer.concat([Buffer.from([0x30, 0x82]), length, ...body]);
}
test('refuses an element length with its top bit set', () => {
    // Run in a child process with a heap cap and a timeout, so that a regression
    // is contained to this test.
    const verifier = new URL('./timestamp-proof.js', import.meta.url).href;
    // One element, two elements, and TOKEN1 with the length in a signed attribute.
    for (const token of [
        Buffer.from('30060284fffffffa', 'hex'),
        Buffer.from('30090201000284fffffff7', 'hex'),
        withSignedAttribute('3084fffffffa'),
    ]) {
        const child = spawnSync(process.execPath, ['--max-old-space-size=128', '--input-type=module', '-e', `
      const { verifyTimestampProof } = await import(${JSON.stringify(verifier)});
      const token = Buffer.from('${token.toString('hex')}', 'hex');
      process.stdout.write(JSON.stringify(verifyTimestampProof(token, '${V.DIGEST1}', '${V.SIGNER_SPKI}')));
    `], { encoding: 'utf8', timeout: 30_000, killSignal: 'SIGKILL' });
        assert.strictEqual(child.status, 0, `${child.signal} ${child.stderr.slice(-400)}`);
        assert.deepStrictEqual(JSON.parse(child.stdout), {
            verified: false, tsa_key_id: null, gen_time: null, reason: 'unparseable_token',
        });
    }
});
test('refuses an authentic token with an out-of-range length appended inside it', () => {
    const body = Buffer.from(V.TOKEN1, 'base64').subarray(4);
    assert.strictEqual(verifyTimestampProof(contentInfo(body), V.DIGEST1, V.SIGNER_SPKI).verified, true);
    for (const length of ['7fffffff', '80000000', 'ffff0000']) {
        const r = verifyTimestampProof(contentInfo(body, Buffer.from(`0584${length}`, 'hex')), V.DIGEST1, V.SIGNER_SPKI);
        assert.strictEqual(r.verified, false, length);
        assert.strictEqual(r.reason, 'unparseable_token', length);
    }
});
test('refuses malformed signed attributes with a reason instead of throwing', () => {
    // A length past the end, a length of 2^31, and an attribute type that is not an OID.
    for (const hex of ['3083ffffff', '308480000000', '301a0509']) {
        const r = verifyTimestampProof(withSignedAttribute(hex), V.DIGEST1, V.SIGNER_SPKI);
        assert.strictEqual(r.verified, false, hex);
        assert.strictEqual(r.reason, 'unparseable_token', hex);
    }
});
test('does not read an OID arc or a tag number past 32 bits as a smaller one', () => {
    const token = Buffer.from(V.TOKEN1, 'base64');
    // contentType 1.2.840.113549.1.7.2 (octets 4 to 14) with last arc 2^32 + 2.
    const arc = verifyTimestampProof(contentInfo(Buffer.from('060d2a864886f70d01079080808002', 'hex'), token.subarray(15)), V.DIGEST1, V.SIGNER_SPKI);
    assert.strictEqual(arc.verified, false);
    assert.strictEqual(arc.reason, 'not_signed_data');
    // The outer SEQUENCE (tag number 16) with tag number 2^32 + 16.
    const tag = verifyTimestampProof(Buffer.concat([Buffer.from('3f9080808010', 'hex'), token.subarray(1)]), V.DIGEST1, V.SIGNER_SPKI);
    assert.strictEqual(tag.verified, false);
    assert.strictEqual(tag.reason, 'unparseable_token');
});
// ── Tokens minted here, for shapes that openssl does not emit ───────────────
const hex = (s) => Buffer.from(s, 'hex');
function tlv(tag, ...parts) {
    const body = Buffer.concat(parts);
    const n = body.length;
    const length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
}
const DIGEST_ALGORITHM = {
    sha256: hex('300d06096086480165030402010500'),
    sha384: hex('300d06096086480165030402020500'),
    sha512: hex('300d06096086480165030402030500'),
};
// ecdsa-with-SHA256, ecdsa-with-SHA384 and ecdsa-with-SHA512.
const ECDSA_ALGORITHM = {
    sha256: hex('300a06082a8648ce3d040302'),
    sha384: hex('300a06082a8648ce3d040303'),
    sha512: hex('300a06082a8648ce3d040304'),
};
const HASHES = Object.keys(DIGEST_ALGORITHM);
const MINTED_KEY = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
// Mints a token, signs it with MINTED_KEY and verifies it under that key. The
// signature covers the TSTInfo and the signed attributes as given, so only the
// given fields can cause a refusal.
function verifyMinted({ digest = 'sha256', // digestAlgorithm
signatureAlgorithm = digest, // the hash that signatureAlgorithm names
signedOver = digest, // the hash that the signature is over
hashAlgorithm = DIGEST_ALGORITHM.sha256, genTime = tlv(0x18, Buffer.from('20260701120000Z')), attribute = Buffer.alloc(0), // appended to the signed attributes
 } = {}) {
    const tstInfoType = hex('060b2a864886f70d0109100104');
    const imprint = Buffer.alloc(32);
    const tstInfo = tlv(0x30, hex('020101'), hex('06028837'), tlv(0x30, hashAlgorithm, tlv(0x04, imprint)), hex('020101'), genTime);
    const attributes = Buffer.concat([
        tlv(0x30, hex('06092a864886f70d010903'), tlv(0x31, tstInfoType)),
        tlv(0x30, hex('06092a864886f70d010904'), tlv(0x31, tlv(0x04, crypto.createHash(digest).update(tstInfo).digest()))),
        attribute,
    ]);
    const signerInfo = tlv(0x30, hex('020103'), tlv(0x80, Buffer.alloc(20)), DIGEST_ALGORITHM[digest], tlv(0xa0, attributes), ECDSA_ALGORITHM[signatureAlgorithm], tlv(0x04, crypto.sign(signedOver, tlv(0x31, attributes), MINTED_KEY.privateKey)));
    const token = tlv(0x30, hex('06092a864886f70d010702'), tlv(0xa0, tlv(0x30, hex('020103'), tlv(0x31, DIGEST_ALGORITHM[digest]), tlv(0x30, tstInfoType, tlv(0xa0, tlv(0x04, tstInfo))), tlv(0x31, signerInfo))));
    return verifyTimestampProof(token, imprint, MINTED_KEY.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'));
}
test('accepts a token whose signed attributes include a UUID-based type (2.25, a 128-bit arc)', () => {
    const r = verifyMinted({ attribute: tlv(0x30, hex('06146983f09da7ebcfdee0c7a1a7b2c0948cc8f9d776'), hex('31020500')) });
    assert.strictEqual(r.verified, true, r.reason);
});
test('refuses an ECDSA token whose algorithm fields name different hashes', () => {
    // Neither field is signed. RFC 5753 section 2.1.1 requires them to agree.
    for (const digest of HASHES) {
        for (const signatureAlgorithm of HASHES) {
            for (const signedOver of new Set([digest, signatureAlgorithm])) {
                const r = verifyMinted({ digest, signatureAlgorithm, signedOver });
                assert.deepStrictEqual([r.verified, r.reason], digest === signatureAlgorithm ? [true, undefined] : [false, 'bad_signature'], `digestAlgorithm ${digest}, ecdsa-with-${signatureAlgorithm}, signed over ${signedOver}`);
            }
        }
    }
});
test('refuses an element that runs past the end of its parent', () => {
    // TOKEN1 with an outer SEQUENCE one octet shorter than its contents.
    const token = Buffer.from(V.TOKEN1, 'base64');
    token.writeUInt16BE(token.readUInt16BE(2) - 1, 2);
    const outer = verifyTimestampProof(token, V.DIGEST1, V.SIGNER_SPKI);
    assert.deepStrictEqual([outer.verified, outer.reason], [false, 'unparseable_token']);
    // Inside signed bytes. The 12 octets after the last signed attribute are the
    // signatureAlgorithm, which is not signed.
    for (const [name, attribute] of [
        ['attribute values', '3006' + '06028837' + '310c'],
        ['attribute value', '3008' + '06028837' + '3102050c'],
        ['attribute', '3014' + '06028837' + '31020500'],
    ]) {
        const r = verifyMinted({ attribute: hex(attribute) });
        assert.deepStrictEqual([r.verified, r.reason], [false, 'unparseable_token'], name);
    }
});
test('refuses a malformed messageImprint hashAlgorithm', () => {
    for (const [name, hashAlgorithm] of [
        ['NULL in place of the OID', '30020500'],
        ['an empty OID', '30020600'],
        ['an empty SEQUENCE', '3000'],
    ]) {
        const r = verifyMinted({ hashAlgorithm: hex(hashAlgorithm) });
        assert.deepStrictEqual([r.verified, r.reason], [false, 'unparseable_token'], name);
    }
});
test('accepts only a genTime that is a real UTC date and time of day', () => {
    // Tag, value and expected gen_time. The Python and Go tests use the same table.
    const cases = [
        [0x18, '20260701120000Z', '2026-07-01T12:00:00Z'],
        [0x18, '20260701235959.9999999999Z', '2026-07-01T23:59:59.9999999999Z'],
        [0x18, '20280229000000Z', '2028-02-29T00:00:00Z'],
        [0x18, '20000229000000Z', '2000-02-29T00:00:00Z'],
        [0x18, '00000101000000Z', '0000-01-01T00:00:00Z'],
        [0x18, '99991231235959Z', '9999-12-31T23:59:59Z'],
        // Month and day.
        [0x18, '20260001120000Z', null],
        [0x18, '20261301120000Z', null],
        [0x18, '20260700120000Z', null],
        [0x18, '20260732120000Z', null],
        [0x18, '20260431120000Z', null],
        [0x18, '20260230120000Z', null],
        [0x18, '20260229120000Z', null],
        [0x18, '21000229120000Z', null],
        // Time of day. The last one was a leap second.
        [0x18, '20260701240000Z', null],
        [0x18, '20260701250000Z', null],
        [0x18, '20260701126000Z', null],
        [0x18, '20260701120060Z', null],
        [0x18, '20161231235960Z', null],
        // Trailing newline.
        [0x18, '20260701120000Z\n', null],
        [0x18, '20260701120000.5Z\n', null],
        // UTCTime.
        [0x17, '260701120000Z', '2026-07-01T12:00:00Z'],
        [0x17, '261301120000Z', null],
        [0x17, '260230120000Z', null],
        [0x17, '260701240000Z', null],
        [0x17, '161231235960Z', null],
        [0x17, '260701120000Z\n', null],
    ];
    for (const [tag, value, want] of cases) {
        const r = verifyMinted({ genTime: tlv(tag, Buffer.from(value)) });
        assert.deepStrictEqual([r.verified, r.gen_time, r.reason], [want !== null, want, want === null ? 'unparseable_token' : undefined], JSON.stringify(value));
    }
});
test('binds the digest BEFORE reporting a signature verdict (wrong digest refuses even with a valid signer)', () => {
    // Correct signer key, but the caller expected the OTHER token's digest:
    // must refuse with digest_mismatch, never leak a signature-based verdict.
    const r = verifyTimestampProof(V.TOKEN1, 'sha256:' + V.DIGEST2, V.SIGNER_SPKI);
    assert.strictEqual(r.reason, 'digest_mismatch');
});
test('gen_time is a well-formed RFC 3339 UTC instant that parses', () => {
    const r = verifyTimestampProof(V.TOKEN1, 'sha256:' + V.DIGEST1, V.SIGNER_SPKI);
    assert.strictEqual(r.verified, true, r.reason);
    assert.ok(!Number.isNaN(Date.parse(r.gen_time)));
    assert.match(r.gen_time, /Z$/);
});
test('tsa_key_id is the SHA-256 fingerprint of the pinned SPKI that verified', () => {
    const r = verifyTimestampProof(V.TOKEN1, 'sha256:' + V.DIGEST1, V.SIGNER_SPKI);
    const expected = 'sha256:' + crypto.createHash('sha256')
        .update(Buffer.from(V.SIGNER_SPKI, 'base64')).digest('hex');
    assert.strictEqual(r.tsa_key_id, expected);
});
