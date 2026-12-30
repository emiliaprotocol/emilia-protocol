'use client';
// SPDX-License-Identifier: Apache-2.0
// EP Class A signoff — approver passkey enrollment (pilot surface).
//
// An org admin runs this with their EP API key (sent only to EP's own API,
// held in component state, never persisted). The admin's authenticated
// entity is recorded as the second-party attestation on the enrollment
// (draft §5.2). The approver completes the passkey ceremony on THEIR device.
// Afterwards, and for somebody who enrolled earlier, the page shows the entry that a
// relying party pins to check this approver's signatures itself.
//
// The key speaks for the organization. After the first passkey of an organization
// a passkey speaks for the new one: the approver's own, or another approver's. The
// service says which, and what it signs (lib/approver-passkeys.ts).

import { useState } from 'react';
import { ApproverKeys, type EnrolledPasskey } from './ApproverKeys';

const mono ={ fontFamily: "'JetBrains Mono', ui-monospace, monospace" };
const field = {
  width: '100%', padding: '10px 12px', borderRadius: 8, border: '1px solid #33302A',
  background: '#16140F', color: '#F5F2EC', fontSize: 14, marginBottom: 12,
};
const wide = {
  width: '100%', padding: '12px 16px', borderRadius: 8, border: 'none', background: '#C9A554', color: '#16140F', fontWeight: 700, fontSize: 14, marginTop: 12,
};
const plainButton = { ...wide, background: 'transparent', border: '1px solid #33302A', color: '#F5F2EC', fontWeight: 500 };
const day = (value: string) => new Date(value).toLocaleString('en-US', { dateStyle: 'long', timeStyle: 'short' });

interface Confirm {
  by: 'own_passkey' | 'colleague'; challenge: string; rpId: string; credential_ids: string[];
  /** No passkey could confirm it. */
  nobody: boolean;
  /** From when the passkey counts without a confirmation. */
  or_counts_from: string;
  /** Those who can confirm it do so with a passkey from before the directory was connected. */
  before_directory?: boolean;
}

const lbl = { display: 'block', fontSize: 11, letterSpacing: '0.1em', textTransform: 'uppercase', color: '#8A857C', marginBottom: 6 };

export default function EnrollApproverPage() {
  const [apiKey, setApiKey] = useState('');
  const [approverId, setApproverId] = useState('');
  const [approverName, setApproverName] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<(EnrolledPasskey & { attested_by?: string; counts_from?: string | null }) | null>(null);
  const [enrolled, setEnrolled] = useState<EnrolledPasskey[] | null>(null);
  const [made, setMade] = useState<{ attestation: unknown; confirm: Confirm } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const post = (step: 'options' | 'verify', more: object = {}) => fetch(`/api/v1/approvers/webauthn/register-${step}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey.trim()}` },
    body: JSON.stringify({ approver_id: approverId.trim(), approver_name: approverName.trim() || undefined, ...more }),
  });
  async function run(work: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try { await work(); } catch (e) { setError(e.message || String(e)); } finally { setBusy(false); }
  }
  /** Stores the new passkey, or finds out what still has to confirm it. */
  async function store(attestation: unknown, more: object = {}) {
    const response = await post('verify', { attestation, ...more });
    const data = await response.json();
    if (response.status === 409 && data.confirm) { setMade({ attestation, confirm: data.confirm }); return; }
    if (response.status === 410) {
      setMade(null);
      throw new Error('More than five minutes have passed, so nothing was enrolled. Create the passkey again.');
    }
    if (!response.ok) throw new Error(data.detail || data.title || 'Enrollment verification failed');
    setMade(null);
    setResult(data);
  }
  /** For somebody who enrolled earlier. A passkey that waits is not among them. */
  const showEnrolled = () => run(async () => {
    setResult(null);
    setMade(null);
    setEnrolled(null);
    if (!apiKey.trim() || !approverId.trim()) throw new Error('EP API key and approver ID are required.');
    const response = await fetch(`/api/v1/approvers/webauthn/credentials?approver_id=${encodeURIComponent(approverId.trim())}`, {
      headers: { Authorization: `Bearer ${apiKey.trim()}` },
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || data.title || 'Could not read the enrolled passkeys');
    setEnrolled(data.credentials);
  });
  const enroll = () => run(async () => {
    setResult(null);
    setMade(null);
    setEnrolled(null);
    if (!apiKey.trim() || !approverId.trim()) throw new Error('EP API key and approver ID are required.');
    const response = await post('options');
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || data.title || 'Could not start enrollment');
    const { startRegistration } = await import('@simplewebauthn/browser');
    await store(await startRegistration({ optionsJSON: data.options }));
  });
  const confirmWithPasskey = () => run(async () => {
    const { attestation, confirm: { challenge, rpId, credential_ids: ids } } = made!;
    const { startAuthentication } = await import('@simplewebauthn/browser');
    let confirmation;
    try {
      confirmation = await startAuthentication({ optionsJSON: { challenge, rpId, allowCredentials: ids.map((id) => ({ id, type: 'public-key' as const })), userVerification: 'required' } });
    } catch { throw new Error('No passkey was used, so nothing was confirmed. Try again.'); }
    await store(attestation, { confirmation });
  });
  const own = made?.confirm.by === 'own_passkey';

  return (
    <div style={{
      minHeight: '100vh', background: '#0E0D0B', color: '#F5F2EC',
      fontFamily: "'Inter', -apple-system, system-ui, sans-serif",
      display: 'flex', justifyContent: 'center', padding: '48px 20px',
    }}>
      <div style={{ width: '100%', maxWidth: 480 }}>
        <div style={{ fontSize: 11, letterSpacing: '0.14em', textTransform: 'uppercase', color: '#C9A554', marginBottom: 6 }}>
          EMILIA Protocol · approver enrollment
        </div>
        <h1 style={{ fontSize: 24, margin: '0 0 8px', fontWeight: 650 }}>Enroll a signing passkey</h1>
        <p style={{ color: '#8A857C', fontSize: 13, lineHeight: 1.6, marginBottom: 12 }}>
          The approver&rsquo;s device generates and holds the key — EP never sees it
          and cannot sign for them. Run this on the approver&rsquo;s own device. The
          authenticated admin key below is recorded as the second-party
          attestation on this enrollment.
        </p>
        <p style={{ color: '#8A857C', fontSize: 13, lineHeight: 1.6, margin: '0 0 24px' }}>
          If your organization has approvers already, a passkey confirms the new one
          within five minutes: this approver&apos;s own, or another approver&apos;s if
          they never had one. Have it at hand. Without that, the new passkey counts
          after 72 hours.
        </p>

        <label htmlFor="ep-key" style={lbl}>EP API key (org admin)</label>
        <input id="ep-key" type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder="ep_live_…" style={{ ...field, ...mono }} />

        <label htmlFor="ep-appr" style={lbl}>Approver ID</label>
        <input id="ep-appr" value={approverId} onChange={(e) => setApproverId(e.target.value)} placeholder="ep:approver:jchen-controller" style={{ ...field, ...mono }} />

        <label htmlFor="ep-name" style={lbl}>Approver name (for receipts)</label>
        <input id="ep-name" value={approverName} onChange={(e) => setApproverName(e.target.value)} placeholder="Jane Chen, Treasury Controller" style={field} />

        <button
          onClick={enroll}
          disabled={busy}
          style={{
            width: '100%', padding: '12px 16px', borderRadius: 8, border: 'none',
            cursor: busy ? 'wait' : 'pointer', background: '#C9A554', color: '#16140F',
            fontWeight: 700, fontSize: 14, marginTop: 4,
          }}
        >
          {busy ? 'Waiting for authenticator…' : 'Create passkey (Face ID / Touch ID / key)'}
        </button>
        <button
          onClick={showEnrolled}
          disabled={busy}
          style={{
            width: '100%', padding: '10px 16px', borderRadius: 8, border: '1px solid #33302A',
            cursor: busy ? 'wait' : 'pointer', background: 'transparent', color: '#C9A554', fontSize: 13, marginTop: 10,
          }}
        >
          Already enrolled? Show the public keys
        </button>

        {made && (
          <div style={{ marginTop: 16, padding: '16px 14px', borderRadius: 8, border: '1px solid #33302A', fontSize: 13, lineHeight: 1.6 }}>
            <strong>One more step</strong>
            <p style={{ color: '#B8B2A7', margin: '6px 0 0' }}>
              {made.confirm.nobody ? `No passkey can confirm this one, so it counts from ${day(made.confirm.or_counts_from)}. Until then every signing page of this approver shows it, and any approver can take it away.`
                : made.confirm.before_directory ? `${own ? 'This approver confirms it' : 'An approver confirms it'} with the passkey they had before your directory was connected, here on this page.`
                  : own ? 'This approver has a passkey already. It confirms the new one. If it is on another device, your browser can show a code to scan with it.'
                    : 'Another approver confirms this passkey with theirs, here on this page. If theirs is on a phone, your browser can show a code to scan.'}
            </p>
            {!made.confirm.nobody && <button onClick={confirmWithPasskey} disabled={busy} style={{ ...wide, cursor: busy ? 'wait' : 'pointer' }}>{own ? 'Confirm with the passkey they have' : 'Let an approver confirm'}</button>}
            <button onClick={() => run(() => store(made.attestation, { wait: true }))} disabled={busy} style={{ ...(made.confirm.nobody ? wide : plainButton), cursor: busy ? 'wait' : 'pointer' }}>{made.confirm.nobody ? 'Enroll it' : `Enroll it without. It counts from ${day(made.confirm.or_counts_from)}`}</button>
            {!made.confirm.nobody && <p style={{ color: '#8A857C', margin: '12px 0 0' }}>{own ? 'Is that passkey lost? Then enroll this one without it.' : 'Can nobody confirm it? Then enroll it without.'} Until it counts, every signing page of this approver shows it, and any approver can take it away.</p>}
          </div>
        )}
        {result && (
          <div style={{ marginTop: 16, padding: '12px 14px', borderRadius: 8, background: '#16271A', color: '#A9D8B0', fontSize: 13, lineHeight: 1.7 }}>
            ✅ Enrolled <strong>{result.approver_id}</strong> (key class A)<br />
            attested by <span style={mono}>{result.attested_by}</span>
            {result.counts_from && <><br />It counts from <strong>{day(result.counts_from)}</strong>. Until then it approves nothing.</>}
            {!result.counts_from && <ApproverKeys passkeys={[result]} />}
          </div>
        )}
        {enrolled && (
          <div style={{ marginTop: 16, padding: '12px 14px', borderRadius: 8, background: '#16271A', color: '#A9D8B0', fontSize: 13, lineHeight: 1.7 }}>
            {enrolled.length === 0
              ? 'No active passkey is enrolled for this approver.'
              : <ApproverKeys passkeys={enrolled} />}
          </div>
        )}
        {error && (
          <div style={{ marginTop: 16, padding: '12px 14px', borderRadius: 8, background: '#2A1714', color: '#E8A398', fontSize: 13 }}>
            {error}
          </div>
        )}
      </div>
    </div>
  );
}
