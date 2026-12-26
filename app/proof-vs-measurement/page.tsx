// SPDX-License-Identifier: Apache-2.0
// /proof-vs-measurement — the regulatory-buyer differentiation cut for EU AI Act
// Article 14: a cryptographic authorization receipt (proof) vs an oversight score
// or dashboard (measurement). Out-clarifies the "evidence" category without naming
// any competitor. Cross-links the broader /human-control thesis + the live demo.

import { discoveryMetadata } from '@/lib/discovery-metadata';
import type { Metadata } from 'next';
import Link from 'next/link';
import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import { styles, cta, color, font } from '@/lib/tokens';

export const metadata: Metadata = discoveryMetadata({
  title: 'Proof, not measurement — EU AI Act Article 14',
  description:
    'For Article 14 human oversight, a cryptographic authorization receipt proves a named human authorized the exact action — verifiable offline. An oversight score only measures how attentive the reviewer probably was. Proof vs measurement.',
  alternates: { canonical: '/proof-vs-measurement' },
});

const ROWS = [
  ['Artifact', 'A number or narrative about the review', 'A cryptographic proof of the authorization itself'],
  ['Evidence', 'Statistical / behavioral — an indicator', 'Mathematical — Ed25519 over RFC 8785 canonical JSON'],
  ['What it binds', 'How attentive the reviewer probably was', 'A named human → an exact action, pre-execution'],
  ['Outsider-verifiable?', 'Only by trusting the issuer', 'Yes — offline, with a public key. No backend, no vendor trust'],
  ['Enforcement', 'Advisory — scores after the fact', 'Fail-closed — no receipt, no execution'],
  ['Gameable?', 'Yes — telemetry is self-reported', 'No — a forged or altered authorization fails verification'],
];

const PROVIDES = [
  ['The audit artifact a regulator can actually check', 'Deterministic verification with a public key; the receipt is the evidence, reproducible by anyone, years later.'],
  ['Override / intervention you can prove', 'Approve, decline, or stop captured as signed, tamper-evident, per-action proof — not a log entry.'],
  ['Enforcement, not exhortation', '428 — no receipt, no execution. Oversight that can be bypassed isn’t oversight.'],
  ['Two-person control where stakes demand it', 'Quorum receipts (a cryptographic two-person rule) + scoped delegation with verify-time constraint enforcement.'],
  ['Built on accepted standards', 'Ed25519 (RFC 8032), JCS (RFC 8785); expresses as JWS (RFC 7515) / COSE; loggable to a transparency service (SCITT). Open IETF Internet-Draft, Apache-2.0.'],
];

export default function ProofVsMeasurementPage() {
  return (
    <>
      <SiteNav activePage="Standards" />
      <main style={styles.page}>
        <section style={{ ...styles.section, paddingTop: 80, paddingBottom: 22 }}>
          <div style={styles.container}>
            <div style={{ ...styles.eyebrow, color: color.gold }}>EU AI ACT · ARTICLE 14 · ANNEX III 2 AUG 2026</div>
            <h1 style={{ ...styles.h1, marginTop: 14 }}>Proof, not measurement.</h1>
            <p style={{ ...styles.body, maxWidth: 760, marginTop: 16, fontStyle: 'italic', color: color.t2 }}>
              Decision logs are testimony. Scores are opinion. Receipts are evidence.
            </p>
            <p style={{ ...styles.body, maxWidth: 760, marginTop: 16 }}>
              Article 14 requires high-risk AI systems to be under <b>effective human oversight</b> — a person must be able to
              decline an output, <b>override</b> it, and <b>stop</b> the system. When a regulator, court, or insurer later asks the
              one question that matters — <i>&ldquo;show me that a specific authorized human approved this irreversible action before
              it ran&rdquo;</i> — most oversight tooling can&rsquo;t answer it.
            </p>
            <div style={{ display: 'flex', gap: 12, marginTop: 22, flexWrap: 'wrap' }}>
              <a href="/briefs/emilia-article-14-proof-vs-measurement.pdf" target="_blank" rel="noopener noreferrer" style={cta.primary}>Download the one-pager (PDF)</a>
              <Link href="/try/receipt-required" style={cta.secondary}>See a receipt enforced</Link>
            </div>
          </div>
        </section>

        <section style={{ ...styles.section, paddingTop: 0, paddingBottom: 18 }}>
          <div style={styles.container}>
            <h2 style={styles.h2}>What most &ldquo;oversight&rdquo; tooling actually produces</h2>
            <p style={{ ...styles.body, maxWidth: 760, marginTop: 10 }}>
              A <b>decision log</b> — self-reported and mutable; testimony, not evidence. An <b>oversight score or dashboard</b> — a
              heuristic rating of how attentive the reviewer <i>probably</i> was, over self-reported telemetry; an opinion <i>about</i>
              the human, not a binding <i>of</i> the human to the act. A <b>&ldquo;human-in-the-loop&rdquo; toggle</b> — proof a step
              existed, not that a named person authorized <i>this</i> action. Having a human in the loop is not proof the human
              exercised authority over a specific irreversible act. Article 14 is about the latter.
            </p>
          </div>
        </section>

        <section style={{ ...styles.section, paddingTop: 0, paddingBottom: 18 }}>
          <div style={styles.container}>
            <h2 style={styles.h2}>The bright line: measurement vs. proof</h2>
            <p style={{ ...styles.body, maxWidth: 760, marginTop: 10 }}>
              Evidence of oversight must do two things a score cannot: <b>bind</b> a named human to an exact action before it ran,
              and <b>verify without trust</b> — confirmable offline, with a public key, without trusting the vendor or the log.
            </p>
            <div style={{ marginTop: 12 }}>
              <div style={{ display: 'flex', gap: 14, padding: '8px 0', borderBottom: `1px solid ${color.border}` }}>
                <span style={{ flex: '0 0 150px', fontFamily: font.mono, fontSize: 11, color: color.t3, textTransform: 'uppercase' }}>&nbsp;</span>
                <span style={{ flex: 1, fontSize: 12.5, color: color.t3, fontFamily: font.mono }}>Oversight score / dashboard / log</span>
                <span style={{ flex: 1, fontSize: 12.5, color: color.gold, fontFamily: font.mono, fontWeight: 700 }}>EMILIA authorization receipt</span>
              </div>
              {ROWS.map(([k, a, b]) => (
                <div key={k} style={{ display: 'flex', gap: 14, padding: '10px 0', borderBottom: `1px solid ${color.border}` }}>
                  <span style={{ flex: '0 0 150px', fontSize: 13, color: color.t1, fontWeight: 600 }}>{k}</span>
                  <span style={{ flex: 1, fontSize: 13, color: color.t2 }}>{a}</span>
                  <span style={{ flex: 1, fontSize: 13, color: color.t1, fontWeight: 600 }}>{b}</span>
                </div>
              ))}
            </div>
            <p style={{ ...styles.body, maxWidth: 760, marginTop: 14 }}>
              A score tells you the oversight was <i>probably</i> real. A receipt <b>proves</b> the authorization happened — and
              refuses to let the action run without it. The binding is load-bearing; the score is, at most, an annotation on top of it.
            </p>
          </div>
        </section>

        <section style={{ ...styles.section, paddingTop: 0, paddingBottom: 18 }}>
          <div style={styles.container}>
            <h2 style={styles.h2}>What EMILIA provides for Article 14</h2>
            <div style={{ marginTop: 8 }}>
              {PROVIDES.map(([h, b]) => (
                <div key={h} style={{ padding: '11px 0', borderTop: `1px solid ${color.border}` }}>
                  <div style={{ ...styles.body, fontSize: 14.5, color: color.t1, fontWeight: 700 }}>{h}</div>
                  <div style={{ ...styles.body, fontSize: 13.5, color: color.t2, marginTop: 3 }}>{b}</div>
                </div>
              ))}
            </div>
            <div style={{ display: 'flex', gap: 12, marginTop: 22, flexWrap: 'wrap' }}>
              <Link href="/human-control" style={cta.primary}>The meaningful-human-control thesis</Link>
              <Link href="/fire-drill/rr-1" style={cta.secondary}>RR-1 maintainer credential</Link>
            </div>
          </div>
        </section>

        <section style={{ ...styles.section, paddingTop: 0 }}>
          <div style={styles.container}>
            <p style={{ ...styles.body, fontSize: 13, color: color.t3, maxWidth: 760 }}>
              Honest scope: a receipt is <b>necessary, not sufficient</b>. It proves a named human authorized the exact action; it
              does not prove the decision was wise, lawful, or fully informed — and a quality signal (e.g. a third-party judgment
              score) can sit <i>inside</i> a receipt as one more claim. EMILIA supplies the load-bearing, verifiable binding the
              rest of an oversight program builds on. Engineering &amp; standards material, not legal advice.
            </p>
          </div>
        </section>
      </main>
      <SiteFooter />
    </>
  );
}
