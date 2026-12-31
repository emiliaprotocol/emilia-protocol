// SPDX-License-Identifier: Apache-2.0
// The App Attest wrapper against the real node-app-attest package. The other
// attestation tests replace the library; these do not.
//
// fixtures/node-app-attest holds a public development attestation from the
// test suite of node-app-attest 1.0.1 (MIT, see the LICENSE beside it).
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { verifyAttestation } from 'node-app-attest';
import { parseAuthenticatorExtensions } from 'node-app-attest/src/verifyAttestation.js';
import { encodeCborSync } from '../lib/cbor-encode.js';
import { canonicalize } from '../packages/verify/index.js';
import {
  createProductionAttestationVerifier,
  inspectAppleAppAssertion,
  inspectAppleAppAttestation,
} from '@/lib/mobile/attestation.js';

const fixture = JSON.parse(readFileSync('tests/fixtures/node-app-attest/attestation-development.json', 'utf8'));
const ATTESTATION = Buffer.from(fixture.attestation, 'base64');
const WHILE_CERTIFICATES_WERE_VALID = () => Date.parse('2024-02-04T00:00:00.000Z');

const TEAM = '5M2Z48UQQY';
const BUNDLE = 'ai.emiliaprotocol.approver';
const BINDING = { challenge_id: 'challenge-1' };

// CBOR tag 55799 ("self-described CBOR") in front of a map key. cbor reads it
// as a different key; cbor2 reads the same key twice and keeps the last one.
const SELF_DESCRIBED = Buffer.from([0xd9, 0xd9, 0xf7]);

function mapOf(...entries: Array<[unknown, unknown, Buffer?]>): Buffer {
  return Buffer.concat([
    Buffer.from([0xa0 + entries.length]),
    ...entries.flatMap(([key, value, tag]) => [
      tag ?? Buffer.alloc(0),
      encodeCborSync(key),
      encodeCborSync(value),
    ]),
  ]);
}

function authenticatorData({ counter = 5, app = `${TEAM}.${BUNDLE}`, signals = false } = {}): Buffer {
  const header = Buffer.alloc(37);
  crypto.createHash('sha256').update(app).digest().copy(header);
  header.writeUInt32BE(counter, 33);
  if (!signals) return header;
  header[32] = 0x80;
  return Buffer.concat([header, encodeCborSync({
    apple_validation_category_01: 4,
    apple_bundle_version_01: '1',
  })]);
}

const device = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });

function sign(data: Buffer, key = device.privateKey): Buffer {
  const clientDataHash = crypto.createHash('sha256').update(Buffer.from(canonicalize(BINDING), 'utf8')).digest();
  const nonce = crypto.createHash('sha256').update(Buffer.concat([data, clientDataHash])).digest();
  return crypto.sign('sha256', nonce, key);
}

function assertion(data = authenticatorData(), key = device.privateKey): Buffer {
  return encodeCborSync({ signature: sign(data, key), authenticatorData: data });
}

async function verifyAssertionBytes(bytes: Buffer, { requireSignals = false } = {}) {
  const advance = vi.fn(async () => true);
  const verifier = createProductionAttestationVerifier({
    config: {
      androidCertificateDigests: [],
      androidPackageName: BUNDLE,
      iosBundleId: BUNDLE,
      appleTeamId: TEAM,
      appleEnvironment: 'production',
      appleAllowedValidationCategories: [4],
      appleAllowedBundleVersions: ['1'],
      appleRequireRuntimeSignals: requireSignals,
    },
    directory: {
      platformKey: async () => ({
        platform_public_key: device.publicKey.export({ type: 'spki', format: 'pem' }),
        app_id: BUNDLE,
        status: 'active',
        valid_from: '2026-01-01T00:00:00.000Z',
        valid_to: '2099-01-01T00:00:00.000Z',
      }),
    },
    counterStore: { advance },
    playDecoder: async () => ({}),
  });
  const result = await verifier({
    platform: 'ios',
    format: 'apple-app-attest',
    token: bytes.toString('base64url'),
    expected_request_hash: Buffer.alloc(32, 1).toString('base64url'),
    expected_binding: BINDING,
    expected_app_id: BUNDLE,
    expected_attestation_key_id: 'apple-key',
  });
  return { result, advance };
}

describe('App Attest assertions through node-app-attest', () => {
  it('accepts a signed assertion and advances the counter it signed', async () => {
    const { result, advance } = await verifyAssertionBytes(assertion());
    expect(result).toMatchObject({ valid: true, assertion_counter: 5 });
    expect(advance).toHaveBeenCalledWith('apple-key', 5);
  });

  it('accepts signed runtime signals when the profile requires them', async () => {
    const { result } = await verifyAssertionBytes(assertion(authenticatorData({ signals: true })), {
      requireSignals: true,
    });
    expect(result.valid).toBe(true);
  });

  const stranger = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const signed = authenticatorData();
  it.each([
    ['another device key', assertion(signed, stranger.privateKey)],
    ['another app', assertion(authenticatorData({ app: `${TEAM}.attacker.app` }))],
    ['a counter of zero', assertion(authenticatorData({ counter: 0 }))],
    ['short authenticator data', assertion(Buffer.alloc(36))],
    ['trailing bytes', Buffer.concat([assertion(), Buffer.from([0])])],
    ['a second item', Buffer.concat([assertion(), encodeCborSync({})])],
    ['a key that is not text', mapOf(
      ['signature', sign(signed)],
      ['authenticatorData', signed],
      [7, 'x'],
    )],
    ['a self-described wrapper', Buffer.concat([SELF_DESCRIBED, assertion()])],
  ])('refuses %s', async (_label, bytes) => {
    const { result, advance } = await verifyAssertionBytes(bytes);
    expect(result.valid).toBe(false);
    expect(advance).not.toHaveBeenCalled();
  });

  // RFC 8746 typed-array tags around a byte string. cbor 11 handles them on a
  // copy; cbor 10 byte-swapped a bad-length one inside the caller's buffer.
  it.each([
    ['a byte array tag', Buffer.from([0xd8, 0x40])],
    ['a 16-bit array tag of odd length', Buffer.from([0xd8, 0x41])],
  ])('refuses %s where bytes are required, leaving the input as it was', (_label, tag) => {
    const data = authenticatorData();
    const bytes = mapOf(['signature', sign(data)], ['authenticatorData', Buffer.alloc(0)]);
    const tagged = Buffer.concat([bytes.subarray(0, -1), tag, encodeCborSync(data)]);
    const given = Buffer.from(tagged);
    expect(() => inspectAppleAppAssertion(given)).toThrow('malformed');
    expect(given.equals(tagged)).toBe(true);
  });

  it('refuses unsigned runtime signals beside the signed authenticator data', async () => {
    const bytes = mapOf(
      ['signature', sign(signed)],
      ['authenticatorData', authenticatorData({ signals: true })],
      ['authenticatorData', signed, SELF_DESCRIBED],
    );
    const { result, advance } = await verifyAssertionBytes(bytes, { requireSignals: true });
    expect(result.valid).toBe(false);
    expect(advance).not.toHaveBeenCalled();
    expect(() => inspectAppleAppAssertion(bytes)).toThrow('malformed');
  });
});

describe('App Attest attestations through node-app-attest', () => {
  const expected = {
    challenge: Buffer.from(fixture.challenge, 'base64'),
    keyId: fixture.keyId,
    bundleIdentifier: 'io.uebelacker.AppAttestExample',
    teamIdentifier: 'V8H6LQ9448',
    allowDevelopmentEnvironment: true,
  };

  it('verifies an Apple attestation from the bytes the inspector re-encodes', () => {
    const { verifiableAttestation } = inspectAppleAppAttestation(ATTESTATION, {
      clock: WHILE_CERTIFICATES_WERE_VALID,
    });
    const result = verifyAttestation({ ...expected, attestation: verifiableAttestation });
    const direct = verifyAttestation({ ...expected, attestation: ATTESTATION });
    expect(result.environment).toBe('development');
    expect(result.publicKey).toBe(direct.publicKey);
    expect(result.receipt.equals(direct.receipt)).toBe(true);
  });

  it('still refuses that attestation for another challenge, app, or environment', () => {
    const { verifiableAttestation: attestation } = inspectAppleAppAttestation(ATTESTATION, {
      clock: WHILE_CERTIFICATES_WERE_VALID,
    });
    expect(() => verifyAttestation({ ...expected, attestation, challenge: 'other' })).toThrow('nonce');
    expect(() => verifyAttestation({ ...expected, attestation, teamIdentifier: TEAM })).toThrow('appId');
    expect(() => verifyAttestation({ ...expected, attestation, allowDevelopmentEnvironment: false }))
      .toThrow('development environment');
  });

  it('refuses a second copy of a field, which only the library would read', () => {
    const fields = {
      fmt: 'apple-appattest',
      attStmt: { x5c: [Buffer.from('leaf'), Buffer.from('intermediate')], receipt: Buffer.from('receipt') },
      authData: authenticatorData(),
    };
    const bytes = mapOf(
      ['fmt', fields.fmt],
      ['attStmt', fields.attStmt],
      ['authData', fields.authData],
      ['attStmt', fields.attStmt, SELF_DESCRIBED],
    );
    expect(() => inspectAppleAppAttestation(bytes)).toThrow('malformed');
  });

  // node-app-attest 2.x checks the type of Apple's two extensions even when the
  // caller asks for no extension policy. 1.0.1 did not read them.
  it('has a library that refuses a validation category encoded as an integer', () => {
    const data = Buffer.concat([
      Buffer.alloc(55),
      encodeCborSync(new Map([[1, 2]])),
      encodeCborSync({ apple_validation_category_01: 4, apple_bundle_version_01: '1' }),
    ]);
    expect(() => parseAuthenticatorExtensions(data)).toThrow('invalid apple_validation_category_01');
  });
});
