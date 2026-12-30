// SPDX-License-Identifier: Apache-2.0
// EMILIA Gate — the Consequence Firewall. Deny-by-default enforcement for
// consequential machine actions at the actuator boundary. Product landing page.

import SiteNav from '@/components/SiteNav';
import ReceiptAudienceNote from '@/components/ReceiptAudienceNote';
import SiteFooter from '@/components/SiteFooter';
import { ProductStoryHero } from '@/components/product-story/ProductStory';
import { WorkforceEntry } from '@/components/workforce/WorkforceStory';
import { GATE_QUALIFICATION } from '@/lib/commercial-offer';
import { styles, cta, color, font } from '@/lib/tokens';

const GATED = [
  { type: 'payment.release', label: 'Money movement', sample: 'Release payment, wire transfer, treasury disbursement', tier: 'Class A' },
  { type: 'payment.bank_details.change', label: 'Bank-detail change', sample: 'Vendor, beneficiary, payroll, or payout destination update', tier: 'Class A' },
  { type: 'deploy.production', label: 'Production deploy', sample: 'Deploy, migration, secret rotation, production config', tier: 'Quorum' },
  { type: 'permission.admin.change', label: 'Permission change', sample: 'Admin grant, role expansion, privileged scope change', tier: 'Quorum' },
  { type: 'data.export', label: 'Sensitive data export', sample: 'Bulk customer, claims, patient, citizen, or employee data export', tier: 'Class A' },
  { type: 'record.delete', label: 'Record deletion', sample: 'Delete or destroy system-of-record state', tier: 'Class A' },
  { type: 'regulated.decision.override', label: 'Regulated override', sample: 'Benefit, credit, clinical, compliance, or safety decision override', tier: 'Quorum' },
];

const RECEIPT_REQUIRED_LOOP = [
  { n: '1', title: 'Request', body: 'An agent or system requests a consequential action at the actuator boundary.' },
  { n: '2', title: 'Challenge', body: 'If the action is guarded and no valid receipt is present, the gate returns 428 Receipt Required and tells the agent exactly what to bring.' },
  { n: '3', title: 'Authorize', body: 'A directory-bound approver — or a quorum, for hard cuts — signs the exact action on an enrolled device-bound authenticator.' },
  { n: '4', title: 'Verify', body: 'Offline, fail-closed: any required current qualification, authority (pinned key), action-binding, assurance tier, freshness, and one-time consumption — no trust in the operator.' },
  { n: '5', title: 'Execute', body: 'Only a passing check reaches the actuator. Deny by default; absence of a receipt is the anomaly, not the default.' },
  { n: '6', title: 'Execution receipt', body: 'On execution the gate emits proof bound to the exact authorization decision — the artifact an auditor, regulator, or incident review replays.' },
];

const SURFACES = [
  { type: 'MCP', label: 'Agent tools', body: 'Wrap any MCP tool in one line (gateMcpTool); a dangerous call without a receipt returns 428.', status: 'Shipped' },
  { type: 'API', label: 'HTTP middleware', body: 'Express / Connect / Next / Go — protect POST / PUT / PATCH / DELETE.', status: 'Shipped' },
  { type: 'FRAMEWORKS', label: 'Agent runtimes', body: 'OpenAI, LangChain, CrewAI, AutoGen — guard tool calls in one wrap().', status: 'Shipped' },
  { type: 'CLOUD', label: 'Infra & platforms', body: 'System-of-record adapters shipped for GitHub, Stripe, Supabase/Postgres, AWS, Kubernetes, Terraform, GCP, Vercel, Cloudflare, Linear, Jira, and Salesforce.', status: 'Shipped' },
  { type: 'ROBOTS', label: 'Actuator sidecar', body: 'A local daemon before motion/tool commands. Pre-authorize a bounded envelope; verify each act offline.', status: 'Reference' },
];

const TIERS = [
  { tier: 'software', body: 'A valid receipt — a software-held key.' },
  { tier: 'class_a', body: 'A device-bound human signoff (WebAuthn / passkey).' },
  { tier: 'quorum', body: 'm-of-n distinct humans — the cryptographic two-person rule.' },
];

const RISK_PLANE = [
  {
    title: 'RP policy · loss schedule',
    body: 'The relying party pins a separately signed loss-allocation schedule to the exact Reliance Program as an admissibility-profile policy input. The schedule never authorizes execution.',
  },
  {
    title: 'Open Exposure Ledger',
    body: 'Before provider invocation, the durable ledger atomically reserves declared exposure against configured ceilings. INVOKING and INDETERMINATE stay open until independent reconciliation.',
  },
  {
    title: 'Exact-action refusal',
    body: 'A signed statement binds the technical refusal to the exact action, failed requirements, challenge, nonce, custody, and time. It is not a legal or adverse-benefit denial.',
  },
  {
    title: 'Coverage attestation',
    body: 'A bounded-period attestation signs the supplied system-of-record and receipt roots, counts, joins, exceptions, and uncertainty. It does not prove that either population is complete.',
  },
  {
    title: 'Receipt census + loss feed',
    body: 'Governed aggregate receipt buckets use coarse primary suppression. Signed loss-experience records preserve external provenance and correction lineage without becoming adjudicated losses.',
  },
];

const DEMO = [
  ['read_status, listed as harmless', 'runs'],
  ['a tool the manifest does not list', 'refused'],
  ['release_payment, no receipt', '428 Receipt Required'],
  ['software receipt', 'refused; needs Class A'],
  ['valid receipt, observed drift', 'refused; field binding failed'],
  ['Class A + bound fields', 'runs'],
  ['same receipt again', 'replay refused'],
  ['tampered amount', 'signature rejected'],
];

const RUN = `node packages/gate/demo.mjs

# output:
# release_paymnt, not in manifest   -> REFUSE 403 (action_not_in_manifest)
# release_payment, no receipt       -> REFUSE 428 (receipt_required)
# release_payment, observed drift   -> REFUSE 428 (execution_binding_failed)
# release_payment, class_a + bound  -> ALLOW
# same receipt again                -> REFUSE 428 (replay_refused)
# reliance packet                   -> RELY`;

const EG1 = [
  'missing receipt → 428',
  'software receipt on a Class-A action → refused',
  'observed execution drift → refused',
  'valid Class-A / quorum receipt → runs',
  'same receipt replay → refused',
  'tampered receipt → refused',
  'execution proof binds to the authorization decision',
  'reliance packet returns verdict: rely',
];

const EG1_RUN = `node packages/gate/eg1.mjs

# EG-1 Conformance — does this integration ENFORCE EMILIA Gate?
#   PASS  missing receipt -> 428
#   PASS  software receipt on Class-A action -> refused
#   PASS  observed execution drift -> refused
#   PASS  valid Class-A/quorum receipt -> runs
#   PASS  same receipt replay -> refused
#   PASS  tampered receipt -> refused
#   PASS  execution proof binds to authorization decision
#   PASS  reliance packet returns verdict "rely"
#   ✓ EG-1 Enforced  (8/8)`;

const CODE = `import { createTrustedActionFirewall } from '@emilia-protocol/gate';

const gate = createTrustedActionFirewall({
  trustedKeys: [process.env.EMILIA_ISSUER_PUBKEY],
  audience: process.env.EMILIA_AUDIENCE, // ep:org:<organization id>:<environment>
  approverKeys: enrolledApproverKeys, // the people who may approve, by credential_id
  rpId: 'emiliaprotocol.ai', // where they approve: here, on the hosted service
  allowedOrigins: ['https://www.emiliaprotocol.ai'],
  store: sharedConsumptionStore,
});

// The facts from your own records. Each has to be the one that was approved.
const observedAction = await paymentSystem.describeRelease('pi_123');

const out = await gate.run({
  selector: { protocol: 'mcp', tool: 'release_payment' },
  receipt,
  observedAction,
}, () => paymentSystem.release(observedAction));

if (!out.ok) return out.body; // e.g. 428 Receipt Required
return out.packet;            // auditor-ready reliance artifact`;

const RECEIPT_PROGRAM_RUN = `npm run demo:receipt-program

# Parent capability: 1000 USD -> delegated 100 USD
# CAID: recomputed from the exact payment action
# RECEIPT -> MATCH -> RESERVE -> EXECUTE -> COMMIT -> CERTIFY
# Child capability remaining: 50 USD
# Certificate: context-bound and present in the evidence log`;

export default function GatePage() {
  return (
    <>
      <SiteNav activePage="Gate" />
      <main style={styles.page}>
        <ProductStoryHero product="gate" />
        <WorkforceEntry />

        {/* The one line */}
        <section style={styles.section}>
          <div style={styles.container}>
            <div style={styles.eyebrow}>THE INVARIANT</div>
            <h2 style={{ ...styles.h2, marginTop: 12, maxWidth: 820 }}>
              If the required evidence does not verify, the protected system does not mutate.
            </h2>
            <p style={{ ...styles.body, maxWidth: 680, marginTop: 16 }}>
              The gate is deployed by the resource owner — the bank, the cloud API, the database, the
              robot controller, the grid. An agent that wants to act must present the mandate and
              evidence the owner requires for that exact work. The guarantee is only as strong as
              that mediation: every protected path must reach Gate at the actual system of record or
              actuator. Verification itself is open and can run offline without an EMILIA service.
            </p>
          </div>
        </section>

        {/* Gate Qualification v2 */}
        <section id="qualification" style={{ ...styles.section, background: 'rgba(245,244,240,0.45)', borderTop: `1px solid ${color.border}`, borderBottom: `1px solid ${color.border}` }}>
          <div style={styles.container}>
            <div style={{ ...styles.eyebrow, color: color.gold }}>
              {GATE_QUALIFICATION.name} · {GATE_QUALIFICATION.profileLabel}
            </div>
            <h2 style={{ ...styles.h2, marginTop: 12, maxWidth: 820 }}>
              Carry accepted evaluation evidence without turning it into execution authority.
            </h2>
            <p style={{ ...styles.lead, maxWidth: 800, marginTop: 18 }}>
              Gate Qualification v2 converts accepted evaluation evidence into a portable,
              time-bounded qualification for one exact measured candidate and assignment. The
              qualification stays bound to its campaign, current status, runtime measurement,
              assignment, policy, and protected request.
            </p>
            <p style={{ fontFamily: font.mono, color: color.gold, fontSize: 14, fontWeight: 600, lineHeight: 1.65, marginTop: 20 }}>
              {GATE_QUALIFICATION.boundaryLine}
            </p>
            <div style={{ marginTop: 28, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 16 }}>
              {[
                ['Qualified', 'The accepted campaign graph and current measurement match this exact candidate, assignment, policy, and request.'],
                ['Authorized', 'The resource owner separately requires AEB and AEC evidence, then applies local policy to decide whether this exact action may proceed.'],
                ['Admitted', 'Gate atomically reserves the operation and consumes one-time authority before the protected adapter can enter the provider.'],
              ].map(([title, body]) => (
                <div key={title} style={{ ...styles.card, padding: 24 }}>
                  <div style={{ ...styles.h3, fontSize: 17 }}>{title}</div>
                  <p style={{ ...styles.body, fontSize: 14, color: color.t2, marginTop: 10 }}>{body}</p>
                </div>
              ))}
            </div>
            <p style={{ ...styles.body, maxWidth: 760, marginTop: 22, fontSize: 14, color: color.t2 }}>
              {GATE_QUALIFICATION.disclaimer} A <code>QUALIFIED</code> result is evidence the local
              Gate may require; it cannot reserve resources, call a provider, or establish that an
              action is wise, legal, or safe.
            </p>
          </div>
        </section>

        {/* Reliance Risk Plane */}
        <section id="reliance-risk-plane" style={styles.section}>
          <div style={styles.container}>
            <div style={{ ...styles.eyebrow, color: color.gold }}>RELIANCE RISK PLANE · GATE 0.20.0</div>
            <h2 style={{ ...styles.h2, marginTop: 12, maxWidth: 860 }}>
              Bound unresolved exposure without turning risk evidence into authorization.
            </h2>
            <p style={{ ...styles.lead, maxWidth: 820, marginTop: 18 }}>
              Gate now carries customer-owned responsibility terms, declared open exposure, exact
              technical refusals, and bounded loss evidence alongside the existing authorization
              lifecycle. Each artifact stays a separate evidence leg under the relying party&rsquo;s
              pinned program and authorities.
            </p>
            <div style={{ marginTop: 32, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(240px, 100%), 1fr))', gap: 16 }}>
              {RISK_PLANE.map(({ title, body }) => (
                <div key={title} style={{ ...styles.card, padding: 24, borderTop: `3px solid ${color.gold}` }}>
                  <div style={{ ...styles.h3, fontSize: 17 }}>{title}</div>
                  <p style={{ ...styles.body, fontSize: 14, color: color.t2, marginTop: 10 }}>{body}</p>
                </div>
              ))}
            </div>
            <p style={{ ...styles.body, maxWidth: 840, marginTop: 24, fontSize: 14, color: color.t2 }}>
              <strong style={{ color: color.t1 }}>The boundary:</strong> EMILIA does not insure,
              bear or allocate loss, adjudicate disputes or losses, establish legal enforceability,
              prove coverage, causation, solvency, or population completeness, or move money.
            </p>
            <div style={{ display: 'flex', gap: 16, marginTop: 22, flexWrap: 'wrap' }}>
              <a href="/proof#reliance-risk-plane" style={{ fontFamily: font.mono, fontSize: 12, color: color.gold }}>
                Inspect the executable claim &rarr;
              </a>
              <a
                href="https://github.com/emiliaprotocol/emilia-protocol/blob/main/docs/architecture/RELIANCE-RISK-PLANE.md"
                target="_blank"
                rel="noopener noreferrer"
                style={{ fontFamily: font.mono, fontSize: 12, color: color.t2 }}
              >
                Read the architecture contract &rarr;
              </a>
            </div>
          </div>
        </section>

        {/* Run it */}
        <section style={{ ...styles.section, background: '#04110d', color: '#FAFAF9', borderTop: `1px solid ${color.border}`, borderBottom: `1px solid ${color.border}` }}>
          <div style={styles.container}>
            <div style={{ ...styles.eyebrow, color: color.gold }}>PROOF IN ONE COMMAND</div>
            <h2 style={{ ...styles.h2, marginTop: 12, color: '#FAFAF9', maxWidth: 760 }}>The product is the refusal sequence.</h2>
            <p style={{ ...styles.body, maxWidth: 700, marginTop: 16, color: 'rgba(250,250,249,0.72)' }}>
              A dangerous action is not argued with. It is challenged, verified, bound to real
              execution fields, consumed once, and turned into a reliance packet. The demo runs
              locally with generated keys; no EMILIA server is trusted.
            </p>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(300px, 100%), 1fr))', gap: 24, marginTop: 32, alignItems: 'start' }}>
              <pre tabIndex={0} style={{ maxWidth: '100%', minWidth: 0, boxSizing: 'border-box', fontFamily: font.mono, fontSize: 12.5, lineHeight: 1.8, color: '#D6D3D1', background: 'rgba(255,255,255,0.04)', border: '1px solid rgba(255,255,255,0.12)', borderRadius: 8, padding: 22, margin: 0, overflowX: 'auto', whiteSpace: 'pre' }}>{RUN}</pre>
              <div style={{ borderTop: '1px solid rgba(255,255,255,0.14)' }}>
                {DEMO.map(([a, b]) => (
                  <div key={a} style={{ display: 'grid', gridTemplateColumns: '1fr auto', gap: 16, padding: '13px 0', borderBottom: '1px solid rgba(255,255,255,0.14)' }}>
                    <div style={{ fontFamily: font.mono, fontSize: 12, color: 'rgba(250,250,249,0.72)' }}>{a}</div>
                    <div style={{ fontFamily: font.mono, fontSize: 12, color: color.gold, textAlign: 'right' }}>{b}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* What it gates */}
        <section style={styles.section}>
          <div style={styles.container}>
            <div style={styles.eyebrow}>WHAT IT GATES</div>
            <h2 style={{ ...styles.h2, marginTop: 12 }}>Default packs for high-risk action families.</h2>
            <p style={{ ...styles.body, maxWidth: 720, marginTop: 16 }}>
              This is not just an amount threshold. EMILIA Gate treats entire action categories as
              high risk and binds the material system-of-record fields for each category.
            </p>
            <div style={{ marginTop: 32, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(280px, 100%), 1fr))', gap: 16 }}>
              {GATED.map((a) => (
                <div key={a.type} style={{ ...styles.card, padding: 24 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, alignItems: 'baseline', flexWrap: 'wrap' }}>
                    <div style={{ minWidth: 0, flex: '1 1 150px', fontFamily: font.mono, fontSize: 11, color: color.gold, letterSpacing: 1, textTransform: 'uppercase', overflowWrap: 'anywhere' }}>{a.type}</div>
                    <div style={{ flex: '0 0 auto', fontFamily: font.mono, fontSize: 10, color: color.t3, letterSpacing: 1, textTransform: 'uppercase', whiteSpace: 'nowrap' }}>{a.tier}</div>
                  </div>
                  <div style={{ ...styles.h3, fontSize: 18, marginTop: 8 }}>{a.label}</div>
                  <div style={{ ...styles.body, fontSize: 14, marginTop: 12, color: color.t2 }}>{a.sample}</div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* One authority profile */}
        <section id="loop" style={styles.section}>
          <div style={styles.container}>
            <div style={styles.eyebrow}>ONE AUTHORITY PROFILE · RECEIPT REQUIRED</div>
            <h2 style={{ ...styles.h2, marginTop: 12 }}>Request → challenge → sign → verify → execute → proof.</h2>
            <p style={{ ...styles.body, maxWidth: 720, marginTop: 16 }}>
              When a mandate requires a fresh exact-action human or quorum decision, Gate can run
              this approval loop. It is one supported profile, not a requirement that every action
              receive a new human click; bounded mandates can authorize unattended work inside
              their finite scope.
            </p>
            <div style={{ marginTop: 32 }}>
              {RECEIPT_REQUIRED_LOOP.map((s) => (
                <div key={s.n} style={{ display: 'flex', gap: 24, padding: '20px 0', borderTop: `1px solid ${color.border}` }}>
                  <div style={{ fontFamily: font.mono, fontSize: 14, color: color.gold, fontWeight: 600, minWidth: 24 }}>{s.n}</div>
                  <div>
                    <div style={{ ...styles.h3, fontSize: 18 }}>{s.title}</div>
                    <div style={{ ...styles.body, fontSize: 15, marginTop: 6, maxWidth: 680 }}>{s.body}</div>
                  </div>
                </div>
              ))}
            </div>
            <p style={{ ...styles.body, maxWidth: 680, marginTop: 24, fontSize: 14, color: color.t2 }}>
              Assurance tiers set the floor per action: <b style={{ color: color.t1 }}>software</b> — {TIERS[0].body} {' '}
              <b style={{ color: color.t1 }}>class_a</b> — {TIERS[1].body} {' '}
              <b style={{ color: color.t1 }}>quorum</b> — {TIERS[2].body}
            </p>
          </div>
        </section>

        {/* Product architecture */}
        <section style={{ ...styles.section, background: 'rgba(245,244,240,0.45)', borderTop: `1px solid ${color.border}`, borderBottom: `1px solid ${color.border}` }}>
          <div style={styles.container}>
            <div style={styles.eyebrow}>THE COMPLETE SYSTEM</div>
            <h2 style={{ ...styles.h2, marginTop: 12, maxWidth: 760 }}>
              Gate enforces. The surrounding layers keep authority bounded, open, and reproducible.
            </h2>
            <div style={{ marginTop: 32, borderTop: `1px solid ${color.border}` }}>
              {[
                ['/product/accountable-signoff', 'Approver Apps', 'Lock the human decision to the exact CAID, show material revisions, and track the consequence without blind replay.'],
                ['/action-escrow', 'Action Escrow', 'Keep document execution, exact release approval, custodian state, and one-time consequence control as separate verifiable rows.'],
                ['/protocol', 'EMILIA Protocol', 'Define the portable evidence and open verification rules beneath Gate.'],
                ['/assurance', 'Assurance Plane', 'Re-perform exact-action evidence, conformance results, and stated formal-model scope; record drift and prepare the technical handoff.'],
              ].map(([href, title, body]) => (
                <a key={title} href={href} className="ep-gate-stack-row" style={{ display: 'grid', gridTemplateColumns: 'minmax(180px, 0.7fr) minmax(280px, 1.3fr) auto', gap: 24, alignItems: 'center', padding: '20px 0', borderBottom: `1px solid ${color.border}`, textDecoration: 'none' }}>
                  <strong style={{ ...styles.h3, fontSize: 16 }}>{title}</strong>
                  <span style={{ ...styles.body, fontSize: 14, color: color.t2 }}>{body}</span>
                  <span aria-hidden style={{ color: color.gold }}>&rarr;</span>
                </a>
              ))}
            </div>
          </div>
        </section>

        {/* Standards composition */}
        <section style={styles.section}>
          <div style={styles.container}>
            <div style={styles.eyebrow}>COMPOSE, DON&apos;T REPLACE</div>
            <h2 style={{ ...styles.h2, marginTop: 12, maxWidth: 800 }}>
              A distinct job at each control layer.
            </h2>
            <p style={{ ...styles.lead, maxWidth: 820, marginTop: 18 }}>
              AgentROA governs calls. ORPRG proves policy permitted the effect. EMILIA verifies
              the exact authority and any required approver evidence under the relying party&rsquo;s
              pinned rules, then controls admission at covered consequence boundaries.
            </p>
            <div style={{ marginTop: 32, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(230px, 100%), 1fr))', gap: 16 }}>
              {[
                ['Evaluation qualification', 'Gate Qualification v2', 'Does accepted evaluation evidence still match this exact measured candidate, assignment, and protected request?'],
                ['Call governance', 'AgentROA', 'Does the call remain inside the agent’s verified delegated scope?'],
                ['Policy permit', 'ORPRG', 'Does the native policy evidence prove this effect was permitted?'],
                ['Exact authority + control', 'EMILIA', 'Does the mandate and any required approver evidence authorize this exact action, and may the protected executor mutate now?'],
              ].map(([label, title, body]) => (
                <div key={title} style={{ ...styles.card, padding: 24 }}>
                  <div style={{ fontFamily: font.mono, fontSize: 10, color: color.gold, letterSpacing: 1.2, textTransform: 'uppercase' }}>{label}</div>
                  <div style={{ ...styles.h3, fontSize: 18, marginTop: 9 }}>{title}</div>
                  <div style={{ ...styles.body, fontSize: 14, marginTop: 10, color: color.t2 }}>{body}</div>
                </div>
              ))}
            </div>
            <p style={{ ...styles.body, maxWidth: 760, marginTop: 24, fontSize: 14, color: color.t2 }}>
              EMILIA does not collapse machine delegation, machine policy, and human authorization
              into one verdict. CAID can correlate their native action descriptions only under the
              exact mapping profiles the relying party pins. A match is not authorization, and a
              missing or lossy mapping returns <code>INDETERMINATE</code> instead of guessing.
            </p>
            <p style={{ ...styles.body, maxWidth: 760, marginTop: 12, fontSize: 14, color: color.t2 }}>
              A <code>QUALIFIED</code> decision can satisfy only the qualification leg of Gate
              composition. Local authorization, atomic admission, provider entry, and effect evidence
              remain separate decisions.
            </p>
          </div>
        </section>

        {/* API */}
        <section style={styles.section}>
          <div style={styles.container}>
            <div style={styles.eyebrow}>THE PRODUCT API</div>
            <h2 style={{ ...styles.h2, marginTop: 12, maxWidth: 780 }}>One ordered path: reserve, execute, commit, prove.</h2>
            <p style={{ ...styles.body, maxWidth: 720, marginTop: 16 }}>
              `gate.run()` makes the ordering hard to get wrong. It reserves the receipt while the
              action is in flight, commits one-time consumption only after success, releases on
              pre-mutation failure, and returns the reliance packet.
            </p>
            <p style={{ ...styles.body, maxWidth: 720, marginTop: 12 }}>
              Gate&apos;s experimental recovery developer surface follows buyer policy before execution.
              The reference scaffold demonstrates a mocked PostgreSQL transaction-control trace; it
              does not establish database mutation, durability, or sandbox confinement. After a
              provider may have acted but the result cannot be established, Gate consumes the
              reservation as indeterminate: no blind retry or refund. Any remedy is a new,
              separately authorized action. Remote compensation is a reserved-capacity building
              block, not a guarantee that an external effect can be reversed.
            </p>
            <pre tabIndex={0} style={{ maxWidth: '100%', minWidth: 0, boxSizing: 'border-box', fontFamily: font.mono, fontSize: 12.5, lineHeight: 1.75, color: '#D6D3D1', background: '#04110d', border: `1px solid ${color.border}`, borderRadius: 8, padding: 22, margin: '28px 0 0', overflowX: 'auto', whiteSpace: 'pre' }}>{CODE}</pre>
            <p style={{ ...styles.body, maxWidth: 720, marginTop: 16, fontSize: 15 }}>
              The example takes a payment approval of the hosted EMILIA service. Your payment system has to describe
              the release with at least <code>action_type</code>, <code>amount_usd</code>, <code>currency</code>,{' '}
              <code>payment_instruction_id</code> and <code>beneficiary_account_hash</code>. Give{' '}
              <code>counterparty_name</code> as well: it is the payee as the approver reads it. A refusal names the
              field that is missing or different. The{' '}
              <a href="/approvers/enroll" style={{ color: color.gold }}>enrollment page</a> shows the entry for{' '}
              <code>approverKeys</code>. The{' '}
              <a href="https://github.com/emiliaprotocol/emilia-protocol/blob/main/packages/gate/README.md#use-it" target="_blank" rel="noopener noreferrer" style={{ color: color.gold }}>README</a>{' '}
              says where the other values come from, also for an issuer of your own.
            </p>
            <ReceiptAudienceNote style={{ ...styles.body, maxWidth: 720, marginTop: 16, fontSize: 15 }} />
            <div style={{ marginTop: 24, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 16 }}>
              {[
                ['428 challenge', 'Missing or bad receipt never reaches the mutation.'],
                ['Observed fields', 'Executor binds facts from the real system, not the request body.'],
                ['Execution record', 'The post-action record commits to the authorization decision and reported outcome; it is not physical proof of effect.'],
                ['Reliance packet', 'Reproducible technical record with checks, evidence head, and limitations.'],
              ].map(([title, body]) => (
                <div key={title} style={{ borderTop: `1px solid ${color.border}`, paddingTop: 14 }}>
                  <div style={{ ...styles.h3, fontSize: 16 }}>{title}</div>
                  <div style={{ ...styles.body, fontSize: 14, color: color.t2, marginTop: 6 }}>{body}</div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Local Authority Engine */}
        <section style={styles.section}>
          <div style={styles.container}>
            <div style={styles.eyebrow}>LOCAL AUTHORITY ENGINE · PRIVATE ALPHA</div>
            <h2 style={{ ...styles.h2, marginTop: 12, maxWidth: 820 }}>
              Authorize a bounded mission once. Let agents operate locally inside it.
            </h2>
            <p style={{ ...styles.lead, maxWidth: 820, marginTop: 18 }}>
              A human signs the permitted action classes, targets, time window, and typed limits.
              The local engine checks each exact action against that program before the
              credential-owning adapter can act.
            </p>
            <div style={{ marginTop: 28, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(230px, 100%), 1fr))', gap: 16 }}>
              {[
                ['Finite by construction', 'Child authority transfers from the signed root; it is never copied into an unlimited fleet credential.'],
                ['AI can only tighten', 'Risk signals may reduce budgets, require review, suspend, or refuse. They cannot widen human-granted authority.'],
                ['No blind retry', 'A lost provider result becomes INDETERMINATE and stays closed until authenticated reconciliation.'],
              ].map(([title, body]) => (
                <div key={title} style={{ ...styles.card, padding: 24 }}>
                  <div style={{ ...styles.h3, fontSize: 17 }}>{title}</div>
                  <p style={{ ...styles.body, fontSize: 14, color: color.t2, marginTop: 10 }}>{body}</p>
                </div>
              ))}
            </div>
            <p style={{ ...styles.body, maxWidth: 780, marginTop: 24, fontSize: 14, color: color.t2 }}>
              Current boundary: a private, single-host alpha for governed pilots. It makes no
              complete-mediation or customer-deployment claim; only actions forced through its
              adapter receive this control.
            </p>
            <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', marginTop: 22 }}>
              <a href="/host" className="ep-cta" style={{ ...cta.primary, display: 'inline-flex' }}>
                See the local Host deployment &rarr;
              </a>
              <a href="/pilot?v=gate" style={cta.secondary}>
                Design a bounded-authority pilot
              </a>
            </div>
          </div>
        </section>

        {/* Receipt programs */}
        <section style={{ ...styles.section, background: 'rgba(245,244,240,0.45)', borderTop: `1px solid ${color.border}`, borderBottom: `1px solid ${color.border}` }}>
          <div style={styles.container}>
            <div style={styles.eyebrow}>RECEIPT PROGRAMS</div>
            <h2 style={{ ...styles.h2, marginTop: 12, maxWidth: 800 }}>
              The instruction, delegated budget, effect, and terminal evidence stay bound.
            </h2>
            <p style={{ ...styles.body, maxWidth: 760, marginTop: 16 }}>
              The receipt-program kernel freezes one CAID-bound action and stable operation ID,
              executes it through Gate&apos;s real bounded-capability path, and signs and records a
              content-addressed certificate over the bounded result and Gate evidence. It is a
              developer surface behind the Consequence Firewall, not a second policy engine or
              ledger.
            </p>
            <p style={{ ...styles.body, maxWidth: 760, marginTop: 12 }}>
              Provider deadline expiry, response loss, or invalid output becomes <code>INDETERMINATE</code>.
              The budget and operation remain closed to blind replay. Production requires durable
              capability state, an atomic evidence log, KMS/HSM signing, a pinned certificate
              context, and a pinned result projection. Signing or logging failure preserves the
              Gate outcome without claiming complete proof.
            </p>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(300px, 100%), 1fr))', gap: 24, marginTop: 28, alignItems: 'start' }}>
              <pre tabIndex={0} style={{ maxWidth: '100%', minWidth: 0, boxSizing: 'border-box', fontFamily: font.mono, fontSize: 12.5, lineHeight: 1.75, color: '#D6D3D1', background: '#04110d', border: `1px solid ${color.border}`, borderRadius: 8, padding: 22, margin: 0, overflowX: 'auto', whiteSpace: 'pre' }}>{RECEIPT_PROGRAM_RUN}</pre>
              <div style={{ ...styles.card, padding: 24 }}>
                <div style={{ ...styles.h3, fontSize: 17 }}>What the certificate proves</div>
                <p style={{ ...styles.body, fontSize: 14, color: color.t2, marginTop: 10 }}>
                  Integrity and exact internal binding under a relying-party-pinned operator key
                  and context, including CAID re-performance, action and operation identity,
                  result digest, opcode sequence, authorization-to-execution linkage, and the
                  complete certificate evidence record.
                </p>
                <div style={{ ...styles.h3, fontSize: 17, marginTop: 22 }}>What it does not prove</div>
                <p style={{ ...styles.body, fontSize: 14, color: color.t2, marginTop: 10 }}>
                  It is not a ZK proof, consensus result, provider attestation, or proof of legal,
                  physical, or commercial correctness. Full re-performance still verifies the
                  referenced authorization, capability, and evidence records under independent
                  trust inputs.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Surfaces */}
        <section id="surfaces" style={styles.section}>
          <div style={styles.container}>
            <div style={styles.eyebrow}>WHERE IT INTEGRATES</div>
            <h2 style={{ ...styles.h2, marginTop: 12 }}>One Gate pattern, several integration boundaries.</h2>
            <div style={{ marginTop: 32, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(300px, 100%), 1fr))', gap: 16 }}>
              {SURFACES.map((s) => (
                <div key={s.type} style={{ ...styles.card, padding: 24 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline' }}>
                    <div style={{ fontFamily: font.mono, fontSize: 11, color: color.gold, letterSpacing: 1 }}>{s.type}</div>
                    <div style={{ fontFamily: font.mono, fontSize: 10, color: ['Shipped', 'Built'].includes(s.status) ? color.green : color.t2, letterSpacing: 1, textTransform: 'uppercase' }}>{s.status}</div>
                  </div>
                  <div style={{ ...styles.h3, fontSize: 17, marginTop: 8 }}>{s.label}</div>
                  <div style={{ ...styles.body, fontSize: 14, marginTop: 10, color: color.t2 }}>{s.body}</div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* CF-1 / EG-1 conformance */}
        <section id="eg1" style={{ ...styles.section, background: '#04110d', color: '#FAFAF9', borderTop: `1px solid ${color.border}`, borderBottom: `1px solid ${color.border}` }}>
          <div style={styles.container}>
            <div style={{ ...styles.eyebrow, color: color.gold }}>CF-1 / EG-1 CONFORMANCE</div>
            <h2 style={{ ...styles.h2, marginTop: 12, color: '#FAFAF9', maxWidth: 820 }}>
              Does your integration actually enforce the gate — or are you just claiming it?
            </h2>
            <p style={{ ...styles.body, maxWidth: 720, marginTop: 16, color: 'rgba(250,250,249,0.72)' }}>
              CF-1 is a public self-description, not a certification. EG-1 is the runnable Gate
              harness behind it: point the harness at your dangerous action; if it passes all eight
              checks, you have a reproducible conformance record instead of a claim. It makes an open PR crisp:
              <i>“this makes <code>delete_row</code> earn EG-1 / CF-1.”</i>
            </p>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(300px, 100%), 1fr))', gap: 24, marginTop: 32, alignItems: 'start' }}>
              <div style={{ borderTop: '1px solid rgba(255,255,255,0.14)' }}>
                {EG1.map((c, i) => (
                  <div key={c} style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', gap: 14, padding: '12px 0', borderBottom: '1px solid rgba(255,255,255,0.14)' }}>
                    <div style={{ fontFamily: font.mono, fontSize: 12, color: color.gold }}>{String(i + 1).padStart(2, '0')}</div>
                    <div style={{ fontFamily: font.mono, fontSize: 12.5, color: 'rgba(250,250,249,0.82)' }}>{c}</div>
                  </div>
                ))}
              </div>
              <div>
                <pre tabIndex={0} style={{ maxWidth: '100%', minWidth: 0, boxSizing: 'border-box', fontFamily: font.mono, fontSize: 12, lineHeight: 1.7, color: '#D6D3D1', background: 'rgba(255,255,255,0.04)', border: '1px solid rgba(255,255,255,0.12)', borderRadius: 8, padding: 22, margin: 0, overflowX: 'auto', whiteSpace: 'pre' }}>{EG1_RUN}</pre>
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10, marginTop: 20, padding: '10px 16px', border: `1px solid ${color.gold}`, borderRadius: 999 }}>
                  <span style={{ width: 8, height: 8, borderRadius: 999, background: color.green, display: 'inline-block' }} />
                  <span style={{ fontFamily: font.mono, fontSize: 12, color: color.gold, letterSpacing: 1, textTransform: 'uppercase' }}>EG-1 Enforced</span>
                </div>
                <div style={{ marginTop: 14 }}>
                  {/* eslint-disable-next-line @next/next/no-img-element -- static SVG badge, next/image is overkill */}
                  <img src="/badges/cf-1.svg" alt="Consequence Firewall: CF-1" width={212} height={20} />
                </div>
                <p style={{ ...styles.body, fontSize: 13, color: 'rgba(250,250,249,0.58)', marginTop: 12 }}>
                  Public definition: <a href="/fire-drill/cf-1" style={{ color: color.gold }}>CF-1 Consequence Firewall conformance</a>.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Honest boundary */}
        <section style={styles.section}>
          <div style={styles.container}>
            <div style={styles.eyebrow}>THE HONEST LIMIT</div>
            <h2 style={{ ...styles.h2, marginTop: 12, maxWidth: 760 }}>It does not stop every bad actor. It makes unauthorized paths visible and refusable.</h2>
            <p style={{ ...styles.body, maxWidth: 680, marginTop: 16 }}>
              A bad actor can build an unguarded machine. EMILIA Gate makes legitimate
              infrastructure refuse consequential actions that lack the authority evidence the
              resource owner requires — so parties with leverage can require an appropriate profile.
              It cannot constrain a path that bypasses Gate. Complete mediation requires the resource
              owner to place the verifier immediately before every protected mutation and to remove
              alternate execution paths. Necessary, not sufficient.
            </p>
            <div style={{ display: 'flex', gap: 12, marginTop: 32, flexWrap: 'wrap' }}>
              <a href="/verify" style={cta.primary}>Verify a receipt</a>
              <a href="/assurance" style={cta.secondary}>Re-perform the evidence</a>
              <a href="/pilot?v=gate" style={cta.secondary}>Request pilot</a>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter />
    </>
  );
}
