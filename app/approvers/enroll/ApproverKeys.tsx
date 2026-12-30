// SPDX-License-Identifier: Apache-2.0
// What somebody who checks approvals himself needs from an enrollment: the finished entry
// for `approverKeys` of the packages.

export interface EnrolledPasskey {
  approver_id: string;
  credential_id: string;
  public_key: string;
}

export function ApproverKeys({ passkeys }: { passkeys: EnrolledPasskey[] }) {
  const entries = Object.fromEntries(passkeys.map(({ approver_id, credential_id, public_key }) => [
    credential_id, { approver_id, key_class: 'A', public_key },
  ]));
  return (
    <>
      <p style={{ margin: '10px 0 6px' }}>
        If you check approvals yourself, for example with EMILIA Gate, copy this into
        {' '}<code>approverKeys</code>. An approval names the passkey by its credential ID.
      </p>
      <pre
        tabIndex={0}
        style={{
          margin: 0, padding: '10px 12px', borderRadius: 8, background: '#0E0D0B', color: '#F5F2EC',
          fontFamily: "'JetBrains Mono', ui-monospace, monospace", fontSize: 12, lineHeight: 1.6, overflowX: 'auto',
        }}
      >
        {JSON.stringify(entries, null, 2)}
      </pre>
    </>
  );
}
