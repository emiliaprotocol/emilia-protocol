'use client';

import Link from 'next/link';
import { useState } from 'react';
import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import { FIRST_ACTIONS, START_FREE_PATH, startFreeBody, type StartFreeResult } from '@/lib/start-free';
import { styles, cta, color, font, radius } from '@/lib/tokens';


interface FieldProps {
  label: React.ReactNode;
  children: React.ReactNode;
  hint?: React.ReactNode;
}

function Field({ label, children, hint }: FieldProps) {
  return (
    <div style={{ marginBottom: 16 }}>
      <label><span style={styles.label}>{label}</span>
      {children}</label>
      {hint && <div style={{ fontSize: 12, color: color.t3, marginTop: 4 }}>{hint}</div>}
    </div>
  );
}

interface CopyRowProps {
  label: string;
  value: string;
}

function CopyRow({ label, value }: CopyRowProps) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* ignore */ }
  };
  return (
    <div style={{ marginBottom: 14 }}>
      <div style={{ fontFamily: font.mono, fontSize: 10, letterSpacing: 1, textTransform: 'uppercase', color: color.t3, marginBottom: 6 }}>{label}</div>
      <div style={{ display: 'flex', gap: 8, alignItems: 'stretch' }}>
        <code tabIndex={0} style={{ flex: 1, fontFamily: font.mono, fontSize: 12.5, background: '#1C1917', color: '#D6D3D1', padding: '12px 14px', borderRadius: radius.sm, overflowX: 'auto', whiteSpace: 'pre' }}>{value}</code>
        <button onClick={copy} className="ep-cta-secondary" style={{ ...cta.secondary, padding: '0 16px' }}>{copied ? 'Copied' : 'Copy'}</button>
      </div>
    </div>
  );
}

export default function SignupPage() {
  const [form, setForm] = useState({ name: '', first: 'fin' });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<StartFreeResult | null>(null);
  const update = (k: string, v: string) => setForm((f) => ({ ...f, [k]: v }));

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true); setError(null);
    try {
      const res = await fetch(START_FREE_PATH, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(startFreeBody(form)),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.detail || body.title || 'That did not work. Please try again.');
      setResult(body);
    } catch (err) {
      setError((err as Error).message);
    }
    setSubmitting(false);
  }

  return (
    <div style={styles.page}>
      <SiteNav activePage="" />

      <section style={{ ...styles.section, maxWidth: 720, paddingTop: 110, paddingBottom: 80 }}>
        {!result ? (
          <>
            <div style={{ fontFamily: font.mono, fontSize: 11, fontWeight: 500, letterSpacing: 2.5, textTransform: 'uppercase', color: color.gold, marginBottom: 20 }}>
              Start free
            </div>
            <h1 style={{ ...styles.h1, marginBottom: 12 }}>Get a test key in 30 seconds.</h1>
            <p style={{ ...styles.body, maxWidth: 560 }}>
              Send one risky action and see what EMILIA would have done with it: let it pass, ask a
              person first, or refuse. The key only watches. It cannot approve or stop anything, so
              nothing of yours can break. No credit card, no sales call.
            </p>

            <form onSubmit={handleSubmit} style={{ ...styles.card, marginTop: 28 }}>
              <Field label="Name" hint="Your team, your agent or your app.">
                <input className="ep-input" style={styles.input} value={form.name} onChange={(e) => update('name', e.target.value)} placeholder="Acme invoice agent" maxLength={160} />
              </Field>
              <Field label="What do you want to try first?" hint="It selects the example you get. The key works for all of them.">
                <select className="ep-input" style={styles.input} value={form.first} onChange={(e) => update('first', e.target.value)}>
                  {FIRST_ACTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
              </Field>
              {error && <p role="alert" style={{ color: color.red, fontSize: 13, margin: '4px 0 14px' }}>{error}</p>}
              <button
                type="submit"
                className="ep-cta"
                disabled={submitting || !form.name.trim()}
                style={{ ...(!form.name.trim() ? cta.disabled : cta.primary), width: '100%', justifyContent: 'center' }}
              >
                {submitting ? 'Creating your key…' : 'Create my test key →'}
              </button>
              <p style={{ fontSize: 12, color: color.t3, marginTop: 14, textAlign: 'center' }}>
                Rather click than type? <Link href="/pilot/sandbox" style={{ color: color.gold }}>Try it in the browser</Link>.
              </p>
            </form>
          </>
        ) : (
          <>
            <div style={{ fontFamily: font.mono, fontSize: 11, fontWeight: 500, letterSpacing: 2.5, textTransform: 'uppercase', color: color.green, marginBottom: 20 }}>
              Your key is ready
            </div>
            <h1 style={{ ...styles.h1, marginBottom: 12 }}>Save your key &mdash; it&rsquo;s shown once.</h1>
            <p style={{ ...styles.body, maxWidth: 560 }}>
              Treat it like a password. Then run the two commands below in a terminal.
            </p>
            <div style={{ ...styles.card, marginTop: 24, borderColor: color.gold }}>
              <CopyRow label="Test key (shown once)" value={result.api_key} />
              <CopyRow label="Organization ID" value={result.organization_id} />
            </div>
            <div style={{ ...styles.card, marginTop: 16 }}>
              <CopyRow label="1. Send your first action" value={result.try_now.curl} />
              <CopyRow label="2. See what would have needed a person" value={result.try_now.report_curl} />
            </div>
            <p style={{ fontSize: 13.5, color: color.t2, lineHeight: 1.7, margin: '20px 0 0' }}>
              This key watches and reports. To let EMILIA stop a real action until the right person
              has approved it, <Link href="/pilot" style={{ color: color.gold }}>ask for a guided pilot</Link>.
              When your approvers set up passkeys for it, the page says &ldquo;One more step&rdquo; from the
              second one on: an approver who has a passkey confirms the new one there, with theirs.
            </p>
            <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', marginTop: 24 }}>
              <Link href="/pilot" className="ep-cta" style={cta.primary}>Ask for a pilot →</Link>
              <Link href="/docs" className="ep-cta-secondary" style={cta.secondary}>Read the quickstart</Link>
            </div>
          </>
        )}
      </section>

      <SiteFooter />
    </div>
  );
}
