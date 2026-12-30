'use client';
// SPDX-License-Identifier: Apache-2.0
// Passkeys that were enrolled for this approver without a confirmation. They do
// not count yet. The approver sees each one here, and can take it away with a
// passkey that works.

import { useState } from 'react';

export interface WaitingPasskey {
  credential_id: string;
  enrolled_at: string | null;
  counts_from: string;
  remove: { challenge: string; rpId: string; credential_ids: string[] };
}

const moment = (value: string) => new Date(value).toLocaleString('en-US', { dateStyle: 'long', timeStyle: 'short' });

export default function WaitingPasskeys({ signoffId, approverId, waiting }: { signoffId: string; approverId: string; waiting: WaitingPasskey[] }) {
  const [gone, setGone] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function remove({ credential_id: id, remove: { challenge, rpId, credential_ids: ids } }: WaitingPasskey) {
    setBusy(true);
    setError(null);
    try {
      const { startAuthentication } = await import('@simplewebauthn/browser');
      let assertion;
      try {
        assertion = await startAuthentication({ optionsJSON: { challenge, rpId, allowCredentials: ids.map((each) => ({ id: each, type: 'public-key' as const })), userVerification: 'required' } });
      } catch { throw new Error('No passkey was used, so nothing was taken away. Try again on the device that has your passkey.'); }
      const response = await fetch(`/api/v1/signoffs/${signoffId}/remove-passkey`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ approver_id: approverId, credential_id: id, assertion }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || data.title || 'The passkey was not taken away');
      setGone((before) => [...before, id]);
    } catch (e) {
      setError((e as Error).message || String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label="New passkeys" style={{ border: '1px solid #7A4A2A', borderRadius: 10, padding: 14, background: '#1F1711', margin: '0 0 20px', fontSize: 13, lineHeight: 1.6 }}>
      <div style={{ fontWeight: 650 }}>{waiting.length === 1 ? 'A new passkey was set up in your name' : 'New passkeys were set up in your name'}</div>
      {waiting.map((passkey) => (gone.includes(passkey.credential_id) ? (
        <p key={passkey.credential_id} style={{ color: '#A9D8B0', margin: '8px 0 0' }}>
          Taken away. It will never count. Tell whoever looks after your organization&rsquo;s API keys: somebody used the key that enrolls approvers.
        </p>
      ) : (
        <div key={passkey.credential_id} style={{ margin: '8px 0 0' }}>
          <p style={{ color: '#D8C9B8', margin: 0 }}>
            {passkey.enrolled_at ? `On ${moment(passkey.enrolled_at)}, without` : 'Without'} a confirmation by a passkey you already have.
            It approves nothing yet. From <strong>{moment(passkey.counts_from)}</strong> it will approve in your name.
            Was that you, on a new device? Then there is nothing to do. If not, take it away now.
          </p>
          <button
            onClick={() => remove(passkey)}
            disabled={busy}
            style={{ marginTop: 8, padding: '9px 14px', borderRadius: 8, border: '1px solid #C97954', background: 'transparent', color: '#F5F2EC', fontWeight: 600, fontSize: 13, cursor: busy ? 'wait' : 'pointer' }}
          >
            {busy ? 'Waiting for your passkey…' : 'Take it away with my passkey'}
          </button>
        </div>
      )))}
      {error && <p role="alert" style={{ color: '#E8A398', margin: '10px 0 0' }}>{error}</p>}
    </section>
  );
}
