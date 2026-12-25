'use client';

import { useState } from 'react';
import SiteNav from '@/components/SiteNav';
import SiteFooter from '@/components/SiteFooter';
import { styles, cta, color, grid, font, radius } from '@/lib/tokens';
import { PROTECTED_WORKFLOW_PILOT } from '@/lib/commercial-offer';

export default function EnterprisePage() {
  const [form, setForm] = useState({ name:'', org:'', title:'', email:'', surface:'', problem:'', notes:'' });
  const [submitting, setSubmitting] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [error, setError] = useState(null);

  const update = (k, v) => setForm(f => ({ ...f, [k]: v }));

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitting(true); setError(null);
    try {
      const res = await fetch('/api/pilot/request', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: form.name,
          org: form.org,
          email: form.email,
          workflow: 'other',
          offer_id: PROTECTED_WORKFLOW_PILOT.id,
          message: [form.title, form.surface, form.problem, form.notes].filter(Boolean).join('\n'),
        }),
      });
      if (!res.ok) throw new Error('Submission failed');
      setSubmitted(true);
    } catch (err) { setError(err.message); }
    setSubmitting(false);
  }

  // Honest enterprise feature list. SAML 2.0 SP + OIDC RP live at
  // app/api/sso/* (lib/sso/, docs/SSO.md); SCIM 2.0 at app/api/scim/v2/*
  // (lib/scim/, docs/SCIM.md); air-gap installer at deploy/airgap/ with a CI
  // audit job. K8s / VMware / OpenShift packaging remains genuinely roadmap:
  // no Helm charts, no operators, no OVF templates in repo.
  const FEATURES = [
    { title: 'VPC / private deployment', body: 'EP runs entirely within your infrastructure boundary. No trust data, policy configurations, or signoff records leave your network. Reference AWS CloudFormation template ships in infrastructure/aws/.' },
    { title: 'SSO — SAML 2.0 + OIDC', body: 'Approvers and admins authenticate through your IdP (Okta, Entra ID, Ping, Google). SAML Service Provider and OIDC Relying Party are built in; signature validation uses vetted libraries, never custom crypto. A successful login mints a signed EP session; the IdP client secret is sealed at rest (AES-256-GCM). Your live IdP tenant is connected during onboarding.' },
    { title: 'SCIM 2.0 provisioning', body: 'Provision — and deprovision — the named humans who can sign off, directly from your directory (RFC 7643/7644: Users, Groups, deactivation, filtering). A provisioned human becomes eligible to enroll a signing passkey; offboarding in your IdP revokes their signing credentials in the same sync.' },
    { title: 'Air-gapped deployment', body: 'A self-contained offline installer: build the bundle on a connected machine, transfer one tarball, install with no network. The running stack has no route off the host — enforced by the network driver, not configuration discipline. The full run on your isolated hardware is validated during onboarding.' },
    { title: 'Data residency', body: 'All trust data, event records, and policy configurations reside in your chosen jurisdiction. Meet data sovereignty requirements without architectural compromise.' },
    { title: 'Evidence retention & legal hold', body: 'Receipts are durable, offline-verifiable evidence by construction. Formal retention policies and legal-hold workflows are scoped per engagement (roadmap); today: full event search and audit-report export.' },
    { title: 'Regulator artifact exports', body: 'Generate structured evidence packages for regulatory examination, mapped to control families used in SOX and sector-specific frameworks (full FISMA / PCI-DSS mapping is roadmap).' },
    { title: 'Investigation tooling', body: 'Query and reconstruct action sequences across time, principals, and trust surfaces via the events API and audit reports. A dedicated forensic investigation mode is engagement-scoped (roadmap).' },
    { title: 'Delegated administration', body: 'Hierarchical administration with scoped permissions. Delegate policy management, signoff configuration, and evidence access to business units without granting global control.' },
  ];

  const ROADMAP = [
    { title: 'On-prem Kubernetes / VMware / OpenShift packaging', body: 'Container images, AWS CFN templates, and the air-gap compose bundle ship today. Helm charts, OpenShift operators, and VMware OVF templates are roadmap — pilots needing them get them as part of the engagement.' },
    { title: 'PIV / CAC / Login.gov integration', body: 'Government identity rails beyond SAML/OIDC — smart-card (PIV/CAC) authentication and Login.gov (private_key_jwt) — are pilot-track for federal engagements.' },
  ];

  return (
    <div style={styles.page}>
      <SiteNav activePage="" />

      {/* Hero */}
      <section style={{ ...styles.section, paddingTop: 100, paddingBottom: 60 }}>
        <div style={styles.eyebrowBlue}>Product / Enterprise</div>
        <h1 style={styles.h1}>EMILIA Gate Enterprise</h1>
        <p style={{ ...styles.body, maxWidth: 640 }}>
          Hardened deployment for regulated environments that require private infrastructure, data residency, and compliance-grade evidence.
        </p>
        <a href="#pilot" className="ep-cta" style={cta.primary}>Request Enterprise Pilot</a>
      </section>

      {/* Features */}
      <section style={styles.sectionAlt}>
        <div style={styles.section}>
          <h2 style={styles.h2}>Enterprise capabilities</h2>
          <p style={styles.body}>
            Gate Enterprise deploys the enforcement and control plane within your infrastructure.
            It includes the managed Gate capabilities plus private trust roots, deployment controls,
            and evidence operations for regulated environments.
          </p>
          <div style={grid.auto(280)}>
            {FEATURES.map((f, i) => (
              <div key={i} className="ep-card-hover" style={styles.card}>
                <div style={styles.cardTitle}>{f.title}</div>
                <div style={styles.cardBody}>{f.body}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Roadmap (pilot-track) — explicit so enterprise procurement teams
          do not mistake aspirational integrations for delivered features. */}
      <section style={styles.section}>
        <div style={styles.eyebrowBlue}>Roadmap (pilot-track)</div>
        <h2 style={styles.h2}>Asked-for, not yet shipped.</h2>
        <p style={styles.body}>
          Items below come up in nearly every enterprise pilot conversation.
          They are scoped per engagement rather than shipped off-the-shelf.
        </p>
        <div style={grid.auto(280)}>
          {ROADMAP.map((f, i) => (
            <div key={i} className="ep-card-hover" style={{ ...styles.card, opacity: 0.85 }}>
              <div style={styles.cardTitle}>{f.title}</div>
              <div style={styles.cardBody}>{f.body}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Deployment models */}
      <section style={styles.section}>
        <h2 style={styles.h2}>Deployment models</h2>
        <p style={styles.body}>Gate Enterprise supports multiple deployment topologies based on your security requirements and infrastructure constraints.</p>
        <div style={grid.stack}>
          {[
            { title: 'Customer VPC (AWS today)', body: 'EP control plane deployed in your cloud account. You control the network boundary, encryption keys, and data lifecycle. We provide the container images, the AWS CloudFormation template (infrastructure/aws/template.yaml), configuration, and operational runbooks.' },
            { title: 'Private cloud / on-prem (pilot-track)', body: 'On-premises deployment for environments that require physical infrastructure control. Container images run anywhere Linux runs; Helm charts, OpenShift operators, and VMware OVF templates are scoped per pilot rather than shipped as off-the-shelf artifacts.' },
            { title: 'Air-gapped', body: 'A self-contained offline installer (deploy/airgap/): build the bundle on a connected machine, transfer one tarball, and install with no network — the running stack has no route off the host, enforced by the network driver. The bundle is built and statically validated in CI (self-containment audit plus a proof that receipts verify with zero network); the full no-egress container run and the deployment on your certified-isolated hardware are performed together during onboarding.' },
            { title: 'Hybrid', body: 'Policy management and event exploration in Gate Cloud, with approval orchestration and evidence storage in your infrastructure. This reduces operational burden while keeping sensitive records within your boundary.' },
          ].map((d, i) => (
            <div key={i} className="ep-card-hover" style={styles.card}>
              <div style={styles.cardTitle}>{d.title}</div>
              <div style={styles.cardBody}>{d.body}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Pilot form */}
      <section id="pilot" style={styles.sectionAlt}>
        <div style={styles.section}>
          <h2 style={styles.h2}>Request Enterprise Pilot</h2>
          {submitted ? (
            <div style={{ ...styles.card, textAlign: 'center', padding: 40 }}>
              <div style={{ fontSize: 20, fontWeight: 700, color: color.green, marginBottom: 8 }}>Thank you</div>
              <p style={{ color: color.t2, fontSize: 15 }}>We review all inquiries personally and will follow up if there is a fit.</p>
            </div>
          ) : (
            <form style={styles.card} onSubmit={handleSubmit}>
              <div style={grid.cols2}>
                {[['name','Name'],['org','Organization'],['title','Title'],['email','Email']].map(([k,label]) => (
                  <div key={k}>
                  <label htmlFor={`pilot-${k}`} style={styles.label}>{label}</label>
                  <input
                    id={`pilot-${k}`}
                    name={k}
                    type={k === 'email' ? 'email' : 'text'}
                    required={k === 'name' || k === 'org' || k === 'email'}
                    autoComplete={k === 'name' ? 'name' : k === 'org' ? 'organization' : k === 'email' ? 'email' : 'organization-title'}
                    className="ep-input"
                    style={styles.input}
                    value={form[k]}
                    onChange={e => update(k, e.target.value)}
                  />
                  </div>
                ))}
                <div style={{ gridColumn: '1 / -1' }}>
                  <label htmlFor="field-trust-surface-of-interest" style={styles.label}>Trust surface of interest</label>
                  <input id="field-trust-surface-of-interest" className="ep-input" style={styles.input} placeholder="e.g. payment controls, privilege escalation, agent governance" value={form.surface} onChange={e => update('surface', e.target.value)} />
                </div>
                <div style={{ gridColumn: '1 / -1' }}>
                  <label htmlFor="field-problem-description" style={styles.label}>Problem description</label>
                  <textarea id="field-problem-description" className="ep-input" style={{ ...styles.input, minHeight: 80, resize: 'vertical' }} value={form.problem} onChange={e => update('problem', e.target.value)} />
                </div>
                <div style={{ gridColumn: '1 / -1' }}>
                  <label htmlFor="field-notes" style={styles.label}>Notes</label>
                  <input id="field-notes" className="ep-input" style={styles.input} value={form.notes} onChange={e => update('notes', e.target.value)} />
                </div>
              </div>
              {error && <p role="alert" aria-live="polite" style={{ color: color.red, fontSize: 13, marginTop: 12 }}>{error}</p>}
              <button type="submit" className="ep-cta" disabled={submitting || !form.name || !form.org || !form.email} style={{ ...(!form.name || !form.org || !form.email ? cta.disabled : cta.primary), marginTop: 20, width: '100%', textAlign: 'center' }}>
                {submitting ? 'Submitting...' : 'Request Enterprise Pilot'}
              </button>
            </form>
          )}
        </div>
      </section>

      <SiteFooter />
    </div>
  );
}
