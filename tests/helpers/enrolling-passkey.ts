// SPDX-License-Identifier: Apache-2.0
// The software passkey from the supplier example, which can also answer a
// browser's "create a passkey" request. No attestation, like most real ones.
import crypto from 'node:crypto';
import { softwarePasskey } from '../../examples/supplier-bank-change/fixture.mjs';

const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const text = (value: string) => Buffer.concat([Buffer.from([0x60 + value.length]), Buffer.from(value)]);

export function enrollingPasskey() {
  const passkey = softwarePasskey();
  return {
    ...passkey,
    /** `id`: under the name of another passkey, which no honest device does. */
    create({ challenge, rpId, origin, id = passkey.credential().id, flags = 0x45, client = {} }: { challenge: string; rpId: string; origin: string; id?: string; flags?: number; client?: object }) {
      const { publicKey } = passkey.credential();
      const rawId = Buffer.from(id, 'base64url');
      const authData = Buffer.concat([
        crypto.createHash('sha256').update(rpId).digest(), Buffer.from([flags]), Buffer.alloc(4), Buffer.alloc(16),
        Buffer.from([0, rawId.length]), rawId, Buffer.from(publicKey),
      ]);
      const attestation = Buffer.concat([
        Buffer.from([0xa3]), text('fmt'), text('none'), text('attStmt'), Buffer.from([0xa0]), text('authData'), Buffer.from([0x58, authData.length]), authData,
      ]);
      const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin, crossOrigin: false, ...client }));
      return { id, rawId: id, type: 'public-key', clientExtensionResults: {}, response: { clientDataJSON: b64u(clientData), attestationObject: b64u(attestation), transports: ['internal'] } };
    },
  };
}
