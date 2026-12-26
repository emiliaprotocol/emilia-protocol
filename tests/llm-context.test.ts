// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import { describe, expect, it } from 'vitest';
import { renderedLlmContext } from './helpers/rendered-llm-context';

const readJson = (relative) => JSON.parse(fs.readFileSync(new URL(`../${relative}`, import.meta.url), 'utf8'));
// The generator's output for the current sources, not the checked-in copies
// (see tests/helpers/rendered-llm-context.ts).
const rendered = renderedLlmContext();
const context = JSON.parse(rendered.machineContext);
const manifest = readJson('conformance/conformance-manifest.json');
const external = readJson('conformance/external/rust-cleanroom-jdieselny.v1.json');
const securityCase = readJson('security/security-case.json');
const standardsStatus = readJson('standards/STATUS.json');
const caidCore = readJson('caid/conformance/vectors.json');
const caidMapping = readJson('caid/conformance/mapping-vectors.json');
const llms = rendered.llms;
const llmsFull = rendered.llmsFull;

describe('EMILIA-REPO-CONTEXT-v1', () => {
  it('takes current conformance counts from the executable manifest', () => {
    expect(context.current_evidence.cross_language_conformance.suites).toBe(manifest.totals.suites);
    expect(context.current_evidence.cross_language_conformance.vectors).toBe(manifest.totals.vectors);
    expect(context.current_evidence.cross_language_conformance.relationship).toBe('same_team_ports');
  });

  it('keeps the external result pinned to the bundle it actually ran', () => {
    expect(context.external_implementation.conformance.vectors).toBe(external.conformance.vectors);
    expect(context.external_implementation.conformance.current_vectors).toBe(manifest.totals.vectors);
    expect(context.external_implementation.conformance.relation_to_current_bundle)
      .toBe(external.conformance.vectors === manifest.totals.vectors
        ? 'current_vector_set'
        : 'time_pinned_prior_vector_set');
    expect(context.external_implementation.construction_evidence.strict_clean_room_acceptance).toBe(false);
  });

  it('takes security-claim status from the resolved machine-verifiable case', () => {
    expect(context.current_evidence.security_case.status).toBe('passed');
    expect(context.current_evidence.security_case.claims).toBe(securityCase.claim_count);
    expect(context.security_claims).toHaveLength(securityCase.claim_count);
  });

  it('surfaces the composed attacker model before an engineering judgment', () => {
    expect(context.current_evidence.formal.tamarin_composed.verifiedObligations).toBe(20);
    expect(context.current_evidence.formal.tamarin_composed.deliberatelyUnsafeCounterexamples).toBe(8);
    expect(llms).toContain('implemented security infrastructure, not architecture-only');
    expect(llms).toContain('composed Tamarin model');
    expect(llms).toContain('/proof');
  });

  it('makes the machine-policy versus human-authorization boundary explicit', () => {
    expect(context.canonical_definitions.some((entry) =>
      entry.term === 'machine policy decision versus human authorization')).toBe(true);
    expect(llmsFull).toContain('machine policy decision versus human authorization');
  });

  it('keeps standards inventory and the non-collapsing vocabulary machine-readable', () => {
    expect(context.standards).toHaveLength(standardsStatus.active_datatracker.length);
    expect(context.standards_portfolio.source).toBe('standards/STATUS.json');
    expect(context.standards_portfolio.decision_vocabulary).toMatchObject({
      VERIFIED: expect.any(String),
      MATCH: expect.any(String),
      SATISFIED: expect.any(String),
      AUTHORIZED: expect.any(String),
      EXECUTED: expect.any(String),
    });
    expect(llmsFull).toContain('## July 19 Published Draft Set');
    expect(context.current_evidence.model_to_matter).toMatchObject({
      profile: 'EP-MODEL-TO-MATTER-v1',
      deterministic_vectors: 25,
      implementation_languages: ['javascript'],
      command: 'npm run m2m:conformance',
    });
    expect(llmsFull).toContain('No biological screening, scientific-safety, physical-truth, deployment, or endorsement claim is made.');
  });

  it('publishes the canonical four-document reading path from standards status', () => {
    expect(context.standards_portfolio.source).toBe('standards/STATUS.json');
    expect(context.standards_portfolio.canonical_reading_path)
      .toEqual(standardsStatus.canonical_four_document_surface);
    expect(context.standards_portfolio.canonical_reading_path).toMatchObject({
      status: 'presentation_only_no_consolidation',
      document_count: 4,
      documents: [
        { order: 1, draft: 'draft-schrock-ep-authorization-receipts', revision: '13' },
        { order: 2, draft: 'draft-schrock-human-authorization-binding', revision: '00' },
        { order: 3, draft: 'draft-schrock-ep-authority-introduction', revision: '03' },
        { order: 4, draft: 'draft-schrock-ep-authorization-evidence-chain', revision: '06' },
      ],
    });
    expect(llmsFull).toContain('## Canonical Four-Document Reading Path');
  });

  it('keeps Gate first and scopes prevention to complete mediation', () => {
    const gatePosition = llms.indexOf('EMILIA Gate');
    const specificationsPosition = llms.indexOf('## Specifications');

    expect(gatePosition).toBeGreaterThanOrEqual(0);
    expect(gatePosition).toBeLessThan(specificationsPosition);
    expect(llms).toContain(context.identity.commercial_product.claim_boundary);
    expect(llmsFull).toContain('Enforcement is non-bypassable only when every protected action path');
    expect(llmsFull).toContain('cannot constrain an operator who controls an alternate execution path');
  });

  it('keeps confidential GTM strategy out of public machine context', () => {
    expect(context.identity).not.toHaveProperty('market_entry');
    expect(context.answering_rules.join(' ')).not.toMatch(/first paid wedge|free adoption wedge/i);
    const workflowRule = context.answering_rules.find((rule) =>
      rule.includes('representative public workflow examples'));
    expect(workflowRule).toContain('finance-operations');
    expect(workflowRule).toContain('Do not infer confidential market priority');
  });

  it('surfaces the executable CAID mapping boundary', () => {
    expect(context.current_evidence.caid).toMatchObject({
      core_vectors: caidCore.vectors.length,
      mapping_vectors: caidMapping.vectors.length,
      same_team_ports: ['javascript', 'python', 'go'],
    });
    expect(context.current_evidence.caid.mapping_verdicts).toContain('INDETERMINATE');
    expect(llmsFull).toContain('material-action matching');
  });

  it('points suppliers to the current notices and explains the limit of a negative lookup', () => {
    for (const guide of [llms, llmsFull]) {
      for (const path of ['/check', '/fake-orders', '/clearinghouse', '/docs/clearinghouse']) {
        expect(guide).toContain(`](https://www.emiliaprotocol.ai${path})`);
      }
      expect(guide).toContain('An unlisted domain may still be fraudulent.');
    }
  });

  it('exposes both concise and machine-readable discovery targets', () => {
    expect(llms).toContain('/llms-full.txt');
    expect(llms).toContain('/.well-known/emilia-context.json');
    expect(context.excluded_as_current_authority.join(' ')).toContain('standards/archive/**');
  });
});

it('keeps the dated research counts traceable in both AI guides', () => {
  const evidence = readJson('public/ietf-references.json');
  const sources = evidence.drafts.flatMap(d => d.external);
  expect(context.research_citations.distinct_outside_drafts).toBe(new Set(sources).size);
  expect(context.research_citations.outside_references).toBe(sources.length);
  for (const draft of evidence.drafts) {
    const all = [...draft.external, ...draft.shared];
    expect(new Set(all).size).toBe(all.length);
    expect(all).not.toContain(draft.id);
    expect(llmsFull).toContain('/archive/id/' + draft.id + '.txt');
  }
  for (const guide of [llms, llmsFull]) {
    expect(guide).toContain('/standards/research');
    expect(guide).toContain(evidence.snapshot);
    expect(guide).toContain(sources.length + ' references');
  }
});
