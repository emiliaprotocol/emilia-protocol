import type { Metadata } from 'next';
import Link from 'next/link';
import SiteNav from '@/components/SiteNav';
import ReceiptAudienceNote from '@/components/ReceiptAudienceNote';
import SiteFooter from '@/components/SiteFooter';
import { cta, color, font, radius } from '@/lib/tokens';

export const metadata: Metadata = {
  title: 'Agent Guard — EMILIA Gate for Tool Calls',
  description:
    'An EMILIA Gate solution profile for consequential agent and MCP tool calls, using action-bound evidence and explicit enforcement at the integrated executor.',
  alternates: { canonical: '/agent-guard' },
  openGraph: {
    images: ['/opengraph-image'],
    title: 'Agent Guard — EMILIA Gate for Tool Calls',
    description:
      'Protect configured consequential tool calls with policy, human approval, and portable authorization evidence.',
    url: 'https://www.emiliaprotocol.ai/agent-guard',
    type: 'website',
  },
  keywords: [
    'AI agent guardrails',
    'AI agent authorization',
    'human in the loop AI agents',
    'agent action approval',
    'LangChain authorization',
    'MCP authorization',
    'agent payment guardrail',
    'autonomous agent safety',
  ],
};

const C = ({ children, style }: { children: any; style?: React.CSSProperties }) => (
  <div style={{ maxWidth: 1120, margin: '0 auto', padding: '0 32px', ...style }}>{children}</div>
);

// Real, copy-pasteable, and honest about auth: this is the gate's actual
// request and response shape (decision: allow | deny + reasons[]). The
// three-way allow / allow_with_signoff / deny ceremony lives in the v1
// precheck adapters documented on /finguard and /govguard.
const HTTP_SNIPPET = `# Ask EMILIA whether this exact action may proceed — before it runs.
curl -s https://www.emiliaprotocol.ai/api/trust/gate \\
  -H 'authorization: Bearer ep_live_…' \\
  -H 'content-type: application/json' \\
  -d '{
    "entity_id": "agent_invoice_bot",
    "action":    "payment.release",
    "context":   { "amount": 50000, "destination": "acct_9f12" }
  }'

# → { "decision": "allow" | "deny", "reasons": [ … ] }
# Signoff-grade decisions (allow_with_signoff) come from the
# /api/v1 precheck adapters — the full ceremony is on /finguard.`;

// The ergonomic wrapper — shipped today in @emilia-protocol/langchain (npm)
// and langchain-emilia (pip). This is the package's real API, verbatim.
const GUARD_SNIPPET = `import { requireReceiptForLangChainTool } from '@emilia-protocol/langchain';

// Wrap anything irreversible. Complete arguments are bound automatically.
const guarded = requireReceiptForLangChainTool(wireMoney, {
  action: 'payment.release',
  trustedKeys: [process.env.EMILIA_ISSUER_PUBKEY],
  audience: process.env.EMILIA_AUDIENCE, // ep:org:<organization id>:<environment>
  store: durableAtomicReceiptStore,
});

await guarded.invoke(
  { amount: 50000, to: 'acct_9f12' },
  { configurable: { emiliaReceipt: exactActionReceipt } },
);
// Missing, wrong-call, forged, or replayed receipt → tool never runs.
// Python: langchain-emilia consumes before effect and attests after.`;

// The demand side — published today in @emilia-protocol/require-receipt (npm).
// This is the package's real middleware API, verbatim.
const REQUIRE_SNIPPET = `import { requireEmiliaReceipt } from '@emilia-protocol/require-receipt';

// Refuse the irreversible action unless a valid, action-bound receipt
// from a trusted issuer rides with the request.
app.post('/release-payment', requireEmiliaReceipt({
  trustedKeys: [process.env.EMILIA_ISSUER_PUBKEY],
  audience:    process.env.EMILIA_AUDIENCE, // ep:org:<organization id>:<environment>
  action:      'payment.release',
  statusCode:  428,
  manifestUrl: '/.well-known/agent-action-control.json',
  authorization: {
    authorization_endpoint: 'https://approve.example.com/api/v1/approvals',
    flow: 'EP-APPROVAL-v1',
  },
  requiredFields: ['action_type', 'amount_usd', 'currency', 'payment_instruction_id', 'beneficiary_account_hash'],
  caidSelector: { field: 'action_caid' },
  maxAgeSec:   900,
}), handler);

// No receipt? The caller gets 428 Receipt Required with a
// challenge; a well-behaved agent obtains one and retries. Verified
// offline — no EMILIA backend. Run: FAST=1 node examples/mcp/payment-server.mjs`;

const FLOW = [
  {
    step: '01', accent: color.green, label: 'Intercept',
    body: 'Your agent is about to do something it can’t take back. One receipt-required wrapper binds the complete executor input before it touches the real world.',
  },
  {
    step: '02', accent: color.blue, label: 'Decide',
    body: 'The configured policy returns allow, require signoff, or deny. Allow means the stated policy was satisfied; it is not a claim that the action is wise, safe, or lawful.',
  },
  {
    step: '03', accent: color.gold, label: 'Record',
    body: 'When the configured evidence profile emits a signed decision, it binds the stated action bytes. A relying party can verify those bytes offline with @emilia-protocol/verify under explicitly pinned trust inputs. A signature verifies those bytes under the pinned key; it does not prove identity, authority, due process, or correctness.',
  },
];

const FRAMEWORKS = [
  { name: 'LangChain', note: 'Wrap any tool before .invoke()' },
  { name: 'CrewAI', note: 'Gate a crew’s high-risk tasks' },
  { name: 'AutoGPT', note: 'Guard the action execution step' },
  { name: 'LlamaIndex', note: 'Approve tool-calling agents' },
  { name: 'Vercel AI SDK', note: 'Guard inside tool() handlers' },
  { name: 'Model Context Protocol', note: 'Native MCP server · 36 tools' },
];

const SCENARIOS = [
  { tag: 'TREASURY', title: 'Agent tries to wire $50K', body: 'An invoice-paying agent attempts a payment to a new account. The configured path blocks until the required exact-action evidence validates. Provider execution and outcome remain separate facts.', enforced: true },
  { tag: 'INFRA', title: 'Agent tries to drop prod', body: 'A coding agent runs a destructive migration on the production database. The action is gated before it executes.', enforced: false },
  { tag: 'BENEFITS', title: 'Agent redirects a benefit', body: 'An agent changes the bank account on a benefits case. The configured path can block for a caseworker decision and record the exact action. That record supports review; it does not prove due process, identity, authority, or correctness.', enforced: true },
  { tag: 'DATA', title: 'Agent exfiltrates PII', body: 'An agent attempts to export a table of personal records to an external destination. The high-risk write is intercepted.', enforced: false },
];

const codeBox: React.CSSProperties = {
  fontFamily: font.mono,
  fontSize: 12.5,
  lineHeight: 1.7,
  color: '#D6D3D1',
  background: '#1C1917',
  border: `1px solid ${color.border}`,
  borderRadius: radius.base,
  padding: '22px 24px',
  margin: 0,
  overflowX: 'auto',
  whiteSpace: 'pre',
};

export default function AgentGuardPage() {
  return (
    <div style={{ minHeight: '100vh', background: color.bg, color: color.t1, fontFamily: font.sans }}>
      <SiteNav activePage="Solutions" />

      {/* HERO */}
      <section style={{ paddingTop: 120, paddingBottom: 80, borderBottom: `1px solid ${color.border}` }}>
        <C>
          <div style={{ fontFamily: font.mono, fontSize: 11, fontWeight: 500, letterSpacing: 2.5, textTransform: 'uppercase', color: color.gold, marginBottom: 28 }}>
            EMILIA Gate solution profile &middot; MCP and agent tool calls
          </div>
          <h1 style={{ fontFamily: font.sans, fontWeight: 700, fontSize: 'clamp(40px, 5.5vw, 72px)', letterSpacing: -2.5, lineHeight: 0.98, color: color.t1, margin: '0 0 28px', maxWidth: 900 }}>
            One line of code between your agent and a{' '}
            <em style={{ fontStyle: 'normal', color: color.gold }}>catastrophe.</em>
          </h1>
          <p style={{ fontSize: 18, color: color.t2, maxWidth: 620, lineHeight: 1.7, margin: '0 0 40px' }}>
            Your AI agent can move money, delete production data, send email, and sign contracts. Agent
            Guard puts EMILIA Gate before the configured tool or executor, then requires the evidence
            your policy names. It protects only the paths actually mediated by that integration.
          </p>
          <p style={{ fontFamily: font.mono, fontSize: 12, color: color.gold, margin: '-20px 0 28px' }}>
            Coming from Scan? Start with one flagged tool.
          </p>
          <p style={{ fontSize: 13, color: color.t3, maxWidth: 650, lineHeight: 1.65, margin: '-14px 0 28px' }}>
            Scan&apos;s protect output is a reviewable protection scaffold, not a patch. Review the generated files,
            bind the real executor path, configure durable consumption and provenance, then test the integration.
          </p>
          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
            <Link href="/guides/require-receipt" className="ep-cta" style={cta.primary}>Add Receipt Required to MCP &rarr;</Link>
            <Link href="/mcp" className="ep-cta-secondary" style={cta.secondary}>See the MCP integration</Link>
            <Link href="/scan" className="ep-cta-secondary" style={cta.secondary}>Scan first</Link>
          </div>
          <p style={{ fontSize: 13, color: color.t3, marginTop: 16, fontFamily: font.mono }}>
            Run the rail now: <span style={{ color: color.t2 }}>FAST=1 node examples/mcp/payment-server.mjs</span> &nbsp;·&nbsp; no account needed
          </p>
        </C>
      </section>

      {/* THE ONE-LINER */}
      <section style={{ padding: '88px 0', borderBottom: `1px solid ${color.border}` }}>
        <C>
          <div style={{ display: 'grid', gridTemplateColumns: '0.85fr 1.15fr', gap: 56, alignItems: 'center' }}>
            <div>
              <div style={{ fontFamily: font.mono, fontSize: 10, letterSpacing: 2, textTransform: 'uppercase', color: color.gold, marginBottom: 16 }}>
                The integration
              </div>
              <h2 style={{ fontFamily: font.sans, fontWeight: 700, fontSize: 'clamp(26px, 3vw, 38px)', letterSpacing: -1, lineHeight: 1.12, color: color.t1, marginBottom: 20 }}>
                Wrap the dangerous action. Ship the same day.
              </h2>
              <p style={{ fontSize: 16, color: color.t2, lineHeight: 1.7, marginBottom: 18 }}>
                No proxy to deploy. No data path to reroute. You call the gate at the decision point;
                EMILIA answers <strong style={{ color: color.t1 }}>allow</strong>, <strong style={{ color: color.t1 }}>require&nbsp;signoff</strong>, or <strong style={{ color: color.t1 }}>deny</strong> &mdash; under the
                policy and trust inputs configured for that mediated path.
              </p>
              <ReceiptAudienceNote style={{ fontSize: 14, color: color.t3, lineHeight: 1.7, margin: '0 0 14px' }} />
              <p style={{ fontSize: 14, color: color.t3, lineHeight: 1.7, margin: '0 0 14px' }}>
                The HTTP call below is live with your API key (signup is free). The wrapper below it ships today on npm and PyPI.
                Exact signatures in the <Link href="/docs" style={{ color: color.gold, textDecoration: 'underline', textUnderlineOffset: 3 }}>docs</Link>.
              </p>
              <p style={{ fontSize: 14, color: color.t3, lineHeight: 1.7, margin: 0 }}>
                The wrapper runs a tool only on a receipt for this one call with its arguments. A payment approval of the
                hosted EMILIA service is for <span style={{ fontFamily: font.mono, color: color.t1 }}>payment.release</span> alone,
                so the wrapper refuses it (<span style={{ fontFamily: font.mono, color: color.t1 }}>action_mismatch</span>). To run a
                payment on such an approval, use <Link href="/gate" style={{ color: color.gold, textDecoration: 'underline', textUnderlineOffset: 3 }}>EMILIA Gate</Link>.
              </p>
            </div>
            <div style={{ display: 'grid', gap: 16 }}>
              <pre tabIndex={0} style={codeBox}>{HTTP_SNIPPET}</pre>
              <pre tabIndex={0} style={codeBox}>{GUARD_SNIPPET}</pre>
            </div>
          </div>
        </C>
      </section>

      {/* THE DEMAND SIDE — RECEIPT REQUIRED */}
      <section style={{ padding: '88px 0', borderBottom: `1px solid ${color.border}` }}>
        <C>
          <div style={{ display: 'grid', gridTemplateColumns: '1.15fr 0.85fr', gap: 56, alignItems: 'center' }}>
            <pre tabIndex={0} style={codeBox}>{REQUIRE_SNIPPET}</pre>
            <div>
              <div style={{ fontFamily: font.mono, fontSize: 10, letterSpacing: 2, textTransform: 'uppercase', color: color.gold, marginBottom: 16 }}>
                The demand side
              </div>
              <h2 style={{ fontFamily: font.sans, fontWeight: 700, fontSize: 'clamp(26px, 3vw, 38px)', letterSpacing: -1, lineHeight: 1.12, color: color.t1, marginBottom: 20 }}>
                No receipt, no irreversible action.
              </h2>
              <p style={{ fontSize: 16, color: color.t2, lineHeight: 1.7, marginBottom: 18 }}>
                The flip side of the gate: make your own endpoint <strong style={{ color: color.t1 }}>require</strong> named evidence.
                An irreversible call with no valid receipt gets a <strong style={{ color: color.t1 }}>428</strong> describing
                exactly what to bring &mdash; a well-behaved agent obtains one and retries, and you verify it offline.
                The agent follows a pinned acquisition endpoint, a named human reviews the exact action,
                and the agent retries without a human operating the integration or support loop.
              </p>
              <p style={{ fontSize: 14, color: color.t3, lineHeight: 1.7, marginBottom: 18 }}>
                This checks only that a payment was approved. It does not compare amount or payee with the
                request, and it takes the same approval again. To run a payment, use{' '}
                <a href="https://github.com/emiliaprotocol/emilia-protocol/blob/main/packages/require-receipt/README.md#run-a-payment-on-a-hosted-approval" target="_blank" rel="noopener noreferrer" style={{ color: color.gold, textDecoration: 'underline', textUnderlineOffset: 3 }}>makeReceiptGate</a>.
              </p>
              <Link href="/guides/require-receipt" style={{ fontFamily: font.mono, fontSize: 13, color: color.gold, textDecoration: 'underline', textUnderlineOffset: 3 }}>
                Add Receipt Required to an MCP server &rarr;
              </Link>
            </div>
          </div>
        </C>
      </section>

      {/* FLOW */}
      <section style={{ padding: '88px 0', background: 'rgba(245,244,240,0.45)', borderBottom: `1px solid ${color.border}` }}>
        <C>
          <div style={{ fontFamily: font.mono, fontSize: 10, letterSpacing: 2, textTransform: 'uppercase', color: color.gold, marginBottom: 16 }}>
            What happens on every call
          </div>
          <h2 style={{ fontFamily: font.sans, fontWeight: 700, fontSize: 'clamp(24px, 2.8vw, 36px)', letterSpacing: -1, lineHeight: 1.15, color: color.t1, maxWidth: 560, marginBottom: 48 }}>
            Intercept, decide, record.
          </h2>
          <div style={{ borderTop: `1px solid ${color.border}` }}>
            {FLOW.map((item) => (
              <div key={item.step} style={{ display: 'grid', gridTemplateColumns: '140px 1fr', gap: 56, alignItems: 'start', padding: '40px 0', borderBottom: `1px solid ${color.border}` }}>
                <div>
                  <div style={{ fontFamily: font.mono, fontSize: 10, letterSpacing: 2, textTransform: 'uppercase', color: item.accent, marginBottom: 10 }}>{item.step}</div>
                  <div style={{ fontFamily: font.mono, fontSize: 11, fontWeight: 600, letterSpacing: 1.5, textTransform: 'uppercase', color: color.t1 }}>{item.label}</div>
                </div>
                <p style={{ fontSize: 16, color: color.t2, lineHeight: 1.72, maxWidth: 620, margin: 0 }}>{item.body}</p>
              </div>
            ))}
          </div>
        </C>
      </section>

      {/* FRAMEWORKS */}
      <section style={{ padding: '88px 0', borderBottom: `1px solid ${color.border}` }}>
        <C>
          <div style={{ fontFamily: font.mono, fontSize: 10, letterSpacing: 2, textTransform: 'uppercase', color: color.gold, marginBottom: 16 }}>
            Drop into any stack
          </div>
          <h2 style={{ fontFamily: font.sans, fontWeight: 700, fontSize: 'clamp(24px, 2.8vw, 36px)', letterSpacing: -1, lineHeight: 1.15, color: color.t1, maxWidth: 600, marginBottom: 16 }}>
            If your agent calls tools, EMILIA can guard them.
          </h2>
          <p style={{ fontSize: 16, color: color.t2, lineHeight: 1.7, maxWidth: 620, marginBottom: 40 }}>
            Agent Guard is framework-agnostic middleware, not a lock-in. It sits at the action
            boundary, wherever that is in your loop &mdash; and it doesn&rsquo;t care whose model your agent runs on.
          </p>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
            {FRAMEWORKS.map((f) => (
              <div key={f.name} style={{ background: color.card, border: `1px solid ${color.border}`, borderRadius: radius.base, padding: '22px 24px' }}>
                <div style={{ fontFamily: font.sans, fontWeight: 600, fontSize: 15, color: color.t1, marginBottom: 6 }}>{f.name}</div>
                <div style={{ fontFamily: font.mono, fontSize: 11, color: color.t3, letterSpacing: 0.2 }}>{f.note}</div>
              </div>
            ))}
          </div>
        </C>
      </section>

      {/* SCENARIOS */}
      <section style={{ padding: '88px 0', background: 'rgba(245,244,240,0.45)', borderBottom: `1px solid ${color.border}` }}>
        <C>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', gap: 24, marginBottom: 40, flexWrap: 'wrap' }}>
            <div>
              <div style={{ fontFamily: font.mono, fontSize: 10, letterSpacing: 2, textTransform: 'uppercase', color: color.gold, marginBottom: 16 }}>
                The agent that tried to
              </div>
              <h2 style={{ fontFamily: font.sans, fontWeight: 700, fontSize: 'clamp(24px, 2.8vw, 36px)', letterSpacing: -1, lineHeight: 1.15, color: color.t1, maxWidth: 520, margin: 0 }}>
                Four things you never want an agent to do unsupervised.
              </h2>
            </div>
            <Link href="/demo" className="ep-cta" style={{ ...cta.primary, flexShrink: 0 }}>Run it live &rarr;</Link>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 12 }}>
            {SCENARIOS.map((s) => (
              <div key={s.title} style={{ background: color.card, border: `1px solid ${color.border}`, borderLeft: `3px solid ${s.enforced ? color.green : color.gold}`, borderRadius: radius.base, padding: '24px 26px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
                  <span style={{ fontFamily: font.mono, fontSize: 9, letterSpacing: 1.5, textTransform: 'uppercase', color: color.t3 }}>{s.tag}</span>
                  <span style={{ fontFamily: font.mono, fontSize: 9, letterSpacing: 1, textTransform: 'uppercase', color: s.enforced ? color.green : color.t3, border: `1px solid ${color.border}`, borderRadius: 2, padding: '2px 7px' }}>
                    {s.enforced ? 'Policy-enforced' : 'Illustrative'}
                  </span>
                </div>
                <h3 style={{ fontFamily: font.sans, fontWeight: 600, fontSize: 16, color: color.t1, marginBottom: 8 }}>{s.title}</h3>
                <p style={{ fontSize: 14, color: color.t2, lineHeight: 1.65, margin: 0 }}>{s.body}</p>
              </div>
            ))}
          </div>
        </C>
      </section>

      {/* CTA */}
      <section style={{ position: 'relative', overflow: 'hidden', padding: '96px 0', background: '#1C1917', borderTop: `3px solid ${color.gold}` }}>
        <div aria-hidden style={{ position: 'absolute', inset: 0, pointerEvents: 'none', backgroundImage: 'radial-gradient(circle, rgba(23, 118, 80,0.06) 1px, transparent 1px)', backgroundSize: '36px 36px' }} />
        <C>
          <div style={{ maxWidth: 640, position: 'relative' }}>
            <h2 style={{ fontFamily: font.sans, fontWeight: 700, fontSize: 'clamp(30px, 4vw, 52px)', letterSpacing: -2, lineHeight: 1.0, color: '#FAFAF9', marginBottom: 24 }}>
              Don&rsquo;t expose a consequential tool without an executor-side boundary.
            </h2>
            <p style={{ fontSize: 16, color: 'rgba(250,250,249,0.7)', lineHeight: 1.7, marginBottom: 36, maxWidth: 520 }}>
              The Protocol, verifier, vectors, SDK, and MCP packages are open. Add EMILIA Gate when you need
              managed policy, approval routing, enforcement operations, and continuous evidence.
            </p>
            <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
              <Link href="/pricing" className="ep-cta" style={{ ...cta.primary, background: '#FAFAF9', color: '#1C1917' }}>See pricing</Link>
              <Link href="/docs" className="ep-cta" style={{ ...cta.primary, background: color.gold, color: '#FAFAF9' }}>Read the docs</Link>
              <Link href="/protocol" className="ep-cta-secondary" style={{ ...cta.secondary, color: 'rgba(250,250,249,0.8)', borderColor: 'rgba(255,255,255,0.15)' }}>How it works</Link>
            </div>
          </div>
        </C>
      </section>

      <SiteFooter />
    </div>
  );
}
