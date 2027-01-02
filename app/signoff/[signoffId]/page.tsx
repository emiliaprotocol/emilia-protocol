// SPDX-License-Identifier: Apache-2.0
// EP Class A signoff — the approval surface. /signoff/[signoffId]
//
// WYSIWYS (draft §11.3 control 1): every field below renders from the
// canonical action object persisted at mint — the exact bytes the action
// hash commits to — never from a re-described copy. The page records
// rendered_at for pilot telemetry (time-to-sign starts here).
//
// Payee and destination are printed next to amount and currency. They are not
// lines of the signed rendering (see lib/wysiwys/payment-lines.ts); the action
// hash covers them. "Risk signals" and a policy that the request named say where
// they come from, because the label alone reads like a finding of EMILIA
// (lib/wysiwys/request-words.ts).

import { Fragment } from 'react';
import type { Metadata } from 'next';
import { getServiceClient } from '@/lib/supabase';
import { logger } from '@/lib/logger.js';
import { SIGNOFF_ID_PATTERN } from '@/lib/webauthn';
import { approvalsRequiredBy } from '@/lib/guard-approvals.js';
import { creatorBoundSignoffRequests, decisionMatchesRequest } from '@/lib/guard-signoff-binding.js';
import { renderAction } from '@/lib/wysiwys/render.js';
import { paymentLines } from '@/lib/wysiwys/payment-lines';
import { requestNote } from '@/lib/wysiwys/request-words';
import { visibleText } from '@/lib/wysiwys/neutralize';
import { signoffConfirmationPhrase } from '@/lib/signoff/ceremony-policy.js';
import { loadApproverCredentials } from '@/lib/webauthn-signoff';
import { removalOptions } from '@/lib/approver-passkeys.js';
import SignoffSigner from './signer';
import WaitingPasskeys, { type WaitingPasskey } from './waiting';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'Signoff required — EMILIA Protocol',
  robots: { index: false, follow: false },
};

const wrap = {
  minHeight: '100vh',
  background: '#0E0D0B',
  color: '#F5F2EC',
  fontFamily: "'Inter', -apple-system, system-ui, sans-serif",
  display: 'flex',
  justifyContent: 'center',
  padding: '48px 20px',
};
const card = { width: '100%', maxWidth: 560 };
const label = { fontSize: 11, letterSpacing: '0.14em', textTransform: 'uppercase', color: '#8A857C', marginBottom: 6 };
const mono = { fontFamily: "'JetBrains Mono', ui-monospace, monospace" };

interface RowProps {
  k: string;
  v: string | number;
  monoVal?: boolean;
  note?: string | null;
}

interface AuditEvent {
  event_type: string;
  actor_id: string;
  after_state: any;
  target_id?: string;
  created_at?: string;
}

function Row({ k, v, monoVal, note }: RowProps) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', gap: note ? '4px 16px' : 16, padding: '10px 0', borderBottom: '1px solid #26231F', ...(note ? { flexWrap: 'wrap' } : null) }}>
      <span style={{ color: '#8A857C', fontSize: 13 }}>{k}</span>
      {note && <span data-origin="request" style={{ flexBasis: '100%', color: '#C97954', fontSize: 12, lineHeight: 1.5 }}>{note}</span>}
      <span style={{ fontSize: 13, textAlign: 'right', wordBreak: 'break-all', ...(note ? { marginLeft: 'auto' } : null), ...(monoVal ? mono : null) }}>{v}</span>
    </div>
  );
}

/** The request could not be read. That does not mean that it is missing. */
function unavailable(error: unknown) {
  logger.error('[signoff page] load failed:', error);
  return (
    <div style={wrap}><div style={card}>
      <h1 style={{ fontSize: 20 }}>This signoff cannot be loaded right now</h1>
      <p style={{ color: '#8A857C' }}>The link may well be valid. Please try again in a few minutes.</p>
    </div></div>
  );
}

type PageParams = { params: Promise<{ signoffId: string }> };

export default async function SignoffPage({ params }: PageParams) {
  const { signoffId } = await params;

  if (!SIGNOFF_ID_PATTERN.test(signoffId || '')) {
    return (
      <div style={wrap}><div style={card}>
        <h1 style={{ fontSize: 20 }}>Invalid signoff link</h1>
        <p style={{ color: '#8A857C' }}>The signoff id in this link is malformed.</p>
      </div></div>
    );
  }

  const supabase = getServiceClient();
  const { data: requests, error: requestError } = await supabase
    .from('audit_events')
    .select('event_type, target_id, actor_id, after_state, created_at')
    .eq('event_type', 'guard.signoff.requested')
    .eq('after_state->>signoff_id', signoffId)
    .limit(1);
  if (requestError) return unavailable(requestError);
  const requestEvent = (requests || [])[0] as AuditEvent | undefined;

  if (!requestEvent) {
    return (
      <div style={wrap}><div style={card}>
        <h1 style={{ fontSize: 20 }}>Signoff not found</h1>
        <p style={{ color: '#8A857C' }}>No pending signoff matches this link.</p>
      </div></div>
    );
  }

  const receiptId = requestEvent.target_id;
  const { data: events, error: eventsError } = await supabase
    .from('audit_events')
    .select('event_type, actor_id, after_state')
    .eq('target_type', 'trust_receipt')
    .eq('target_id', receiptId)
    .in('event_type', ['guard.trust_receipt.created', 'guard.signoff.approved', 'guard.signoff.rejected']);
  if (eventsError) return unavailable(eventsError);
  const typedEvents = (events || []) as AuditEvent[];

  const created = typedEvents.find((e) => e.event_type === 'guard.trust_receipt.created');
  const requestIsCreatorBound = creatorBoundSignoffRequests([requestEvent], created)
    .some((s) => s.signoff_id === signoffId);
  if (!created || !requestIsCreatorBound) {
    return (
      <div style={wrap}><div style={card}>
        <h1 style={{ fontSize: 20 }}>Signoff not found</h1>
        <p style={{ color: '#8A857C' }}>No valid pending signoff matches this link.</p>
      </div></div>
    );
  }

  const decided = requestIsCreatorBound
    ? typedEvents.find(
        (e) => e.event_type !== 'guard.trust_receipt.created'
          && decisionMatchesRequest(e, requestEvent.after_state),
      )
    : null;
  const base = created?.after_state || {};
  const action = base.canonical_action || null;
  const rendered = action ? renderAction(action) : null;
  const intendedApproverId = requestEvent.after_state.approver_id
    || requestEvent.after_state.quorum?.approver_id
    || '';
  const expired = new Date(requestEvent.after_state.expires_at) < new Date();
  const status = decided
    ? (decided.event_type === 'guard.signoff.approved' ? 'approved' : 'rejected')
    : expired ? 'expired' : 'pending';

  // Pilot telemetry: time-to-sign starts at first render. ignoreDuplicates
  // keeps the FIRST render time — refreshes don't reset the clock.
  if (status === 'pending') {
    await supabase.from('signoff_metrics').upsert(
      { signoff_id: signoffId, receipt_id: receiptId, rendered_at: new Date().toISOString() },
      { onConflict: 'signoff_id', ignoreDuplicates: true },
    );
  }

  // Passkeys that were enrolled for this approver without a confirmation and do
  // not count yet. Shown whatever became of this signoff: the approver has to
  // hear of them before they count.
  // Null when that could not be found out. The page says so, and signing goes on.
  const organizationId: string | null = base.organization_id || base.canonical_action?.organization_id || null;
  let waiting: WaitingPasskey[] | null = [];
  if (organizationId && intendedApproverId) {
    try {
      const loaded = await loadApproverCredentials(supabase, intendedApproverId, organizationId);
      waiting = !loaded.waiting ? null : await Promise.all(loaded.waiting.map(async ({ credential_id: id, enrolled_at: enrolledAt, counts_from: countsFrom }) => ({
        credential_id: id, enrolled_at: enrolledAt, counts_from: countsFrom,
        remove: await removalOptions(supabase, { organizationId, approverId: intendedApproverId, credentialId: id }),
      })));
    } catch {
      waiting = null;
    }
  }

  // This page shows one person's signoff. The receipt may need more people.
  const approvalsRequired = approvalsRequiredBy(base);
  // An amount with cents is a decimal string in the signed action.
  const amount = ['number', 'string'].includes(typeof action?.amount) ? action.amount : null;
  const currency = typeof action?.currency === 'string' ? action.currency : null;
  let confirmationPhrase = '';
  if (status === 'pending' && base.required_assurance === 'A') {
    try {
      confirmationPhrase = signoffConfirmationPhrase(base.action_type, base.action_hash);
    } catch {
      // The options endpoint independently refuses a Class-A ceremony that
      // cannot derive this exact action-specific phrase.
    }
  }

  return (
    <div style={wrap}>
      <div style={card}>
        <div style={{ ...label, color: '#C9A554' }}>EMILIA Protocol · signoff {status === 'pending' ? 'required' : status}</div>
        <h1 style={{ fontSize: 24, margin: '0 0 4px', fontWeight: 650 }}>
          {(base.action_type || 'high-risk action').replace(/_/g, ' ')}
        </h1>
        {amount !== null && (
          <div style={{ ...mono, fontSize: 40, fontWeight: 700, margin: '12px 0 4px' }}>
            {currency || 'Amount'} {amount}
          </div>
        )}
        <p style={{ color: '#8A857C', fontSize: 13, marginTop: 4 }}>
          {approvalsRequired > 1
            ? `${approvalsRequired} different people must sign this exact action before it can proceed. You are asked for one of these signatures.`
            : 'A named human must sign this exact action before it can proceed.'}{' '}
          Review every field — your signature binds them all. EMILIA checked which account
          sent this request, not whether its details are true.
        </p>

        <div style={{ margin: '20px 0 8px' }}>
          {rendered ? (
            <>
              {rendered.lines.map(({ label: lineLabel, value }) => (
                <Fragment key={lineLabel}>
                  <Row k={lineLabel} v={visibleText(value)} monoVal note={requestNote(lineLabel, base)} />
                  {lineLabel === 'Currency' && paymentLines(action).map((line) => (
                    <Row key={line.label} k={line.label} v={line.value} monoVal />
                  ))}
                </Fragment>
              ))}
              {action.action_caid && (
                <Row k="Canonical action identifier" v={visibleText(String(action.action_caid))} monoVal />
              )}
              <Row k="Intended approver" v={intendedApproverId || '∅'} monoVal />
              <Row k="Expires" v={requestEvent.after_state.expires_at} monoVal />
              <Row k="Action hash" v={base.action_hash || rendered.action_hash} monoVal />
              <Row k="Display hash" v={rendered.display_hash} monoVal />
              <Row k="Render profile" v={rendered.render_profile} monoVal />
            </>
          ) : (
            <p style={{ color: '#C97954', fontSize: 13 }}>
              This receipt was minted before canonical-action persistence; the
              exact signed bytes cannot be rendered. Hash:{' '}
              <span style={mono}>{(base.action_hash || requestEvent.after_state.action_hash || '').slice(0, 24)}…</span>
            </p>
          )}
        </div>

        {action && (
          <section style={{ margin: '8px 0 20px' }} aria-label="Complete signed action">
            <div style={{ color: '#8A857C', fontSize: 12, marginBottom: 8 }}>
              Complete signed action — every extension field the action hash commits to
            </div>
            <p style={{ color: '#C97954', fontSize: 12, lineHeight: 1.5, margin: '0 0 8px' }}>
              EMILIA has not checked that what the request states is true.
            </p>
            <pre tabIndex={0} style={{ ...mono, fontSize: 11, background: '#16140F', padding: 12, borderRadius: 8, overflowX: 'auto' }}>
              {visibleText(JSON.stringify(action, null, 2))}
            </pre>
          </section>
        )}

        {waiting === null && (
          <p role="status" style={{ color: '#C97954', fontSize: 13, lineHeight: 1.6, margin: '0 0 20px' }}>
            We could not check just now whether a new passkey was set up in your name. Reload this page to check.
          </p>
        )}
        {waiting && waiting.length > 0 && <WaitingPasskeys signoffId={signoffId} approverId={intendedApproverId} waiting={waiting} />}

        <SignoffSigner
          signoffId={signoffId}
          intendedApproverId={intendedApproverId}
          status={status}
          expectedActionHash={base.action_hash || ''}
          expectedDisplayHash={rendered?.display_hash || ''}
          expectedRenderProfile={rendered?.render_profile || ''}
          confirmationPhrase={confirmationPhrase}
          approvalsRequired={approvalsRequired}
        />

        <p style={{ color: '#56524B', fontSize: 11, marginTop: 28, lineHeight: 1.6 }}>
          Signing uses a passkey on this device (Face ID / Touch ID / security
          key). The challenge your authenticator signs is the SHA-256 of the
          canonical authorization context for this exact action — the receipt
          this produces verifies offline with <span style={mono}>@emilia-protocol/verify</span>.
        </p>
      </div>
    </div>
  );
}
