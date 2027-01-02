// SPDX-License-Identifier: Apache-2.0
// Generated from coverage-reconciliation-runner.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { COVERAGE_RECONCILIATION_REPORT_V2_VERSION, COVERAGE_RECONCILIATION_REPORT_VERSION, COVERAGE_SOURCE_INVENTORY_VERSION, assertCoveragePopulationConservation, coveragePopulationRoot, runCoverageReconciliation, signCoverageSourceInventory, verifyCoverageReconciliationReportBinding, verifyCoverageSourceInventory, } from './coverage-reconciliation-runner.js';
import { verifyCoverageReconciliationAttestation } from './coverage-reconciliation-attestation.js';
import { riskDigest } from './dist/reliance-risk-crypto.js';
const D = (character) => `sha256:${character.repeat(64)}`;
const C = (character) => (`canactid:1:health.medical-prior-authorization-review.1:jcs-sha256:${character.repeat(43)}`);
const PERIOD = {
    start: '2026-07-01T00:00:00Z',
    end: '2026-08-01T00:00:00Z',
};
const PROGRAM = {
    program_id: 'rp.payer.pas.1',
    version: 3,
    source_digest: D('1'),
    program_digest: D('2'),
};
const systemRecords = () => [
    { record_id: 'pas:effect:100', caid: C('A'), action_digest: D('a'), classification: 'effect' },
    { record_id: 'pas:effect:101', caid: C('B'), action_digest: D('b'), classification: 'effect' },
    {
        record_id: 'pas:effect:102', caid: C('C'), action_digest: D('c'), classification: 'excluded',
        classification_rule_id: 'ep:coverage:excluded:out-of-scope-action-class:1',
    },
    {
        record_id: 'pas:effect:103', caid: C('D'), action_digest: D('d'), classification: 'exception',
        classification_rule_id: 'ep:coverage:exception:declared-emergency-override:1',
    },
];
const receiptRecords = () => [
    { record_id: 'gate:receipt:100', caid: C('A'), action_digest: D('a'), classification: 'receipt' },
    { record_id: 'gate:receipt:104', caid: C('E'), action_digest: D('e'), classification: 'receipt' },
    { record_id: 'gate:receipt:105', caid: C('F'), action_digest: D('f'), classification: 'indeterminate' },
];
function keys() {
    const systemKey = generateKeyPairSync('ed25519');
    const receiptKey = generateKeyPairSync('ed25519');
    const relyingParty = generateKeyPairSync('ed25519');
    return {
        systemKey,
        receiptKey,
        relyingParty,
        trusted_keys: {
            'key:pas-source': {
                issuer_id: 'operator:pas-system-of-record',
                public_key: systemKey.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
            },
            'key:gate-receipts': {
                issuer_id: 'operator:emilia-gate',
                public_key: receiptKey.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
            },
            'key:payer-reconciler': {
                issuer_id: 'payer:example',
                public_key: relyingParty.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
            },
        },
    };
}
function signedInputs() {
    const material = keys();
    const system = signCoverageSourceInventory({
        inventory_id: 'pas:sor:2026-07',
        inventory_kind: 'system_of_record',
        source_system_id: 'pas:synthetic-payer',
        source_operator_id: 'operator:pas-system-of-record',
        period: PERIOD,
        mapping_profile_digest: D('3'),
        issued_at: '2026-08-01T00:05:00Z',
        expires_at: '2026-08-08T00:05:00Z',
    }, systemRecords(), {
        issuer_id: 'operator:pas-system-of-record',
        key_id: 'key:pas-source',
        private_key: material.systemKey.privateKey,
    });
    const receipts = signCoverageSourceInventory({
        inventory_id: 'gate:receipts:2026-07',
        inventory_kind: 'receipt_population',
        source_system_id: 'emilia-gate:synthetic-payer',
        source_operator_id: 'operator:emilia-gate',
        period: PERIOD,
        mapping_profile_digest: D('4'),
        issued_at: '2026-08-01T00:05:00Z',
        expires_at: '2026-08-08T00:05:00Z',
    }, receiptRecords(), {
        issuer_id: 'operator:emilia-gate',
        key_id: 'key:gate-receipts',
        private_key: material.receiptKey.privateKey,
    });
    return { ...material, system, receipts };
}
test('signs deterministic source roots and verifies them against the supplied records', () => {
    const fixture = signedInputs();
    assert.equal(fixture.system['@version'], COVERAGE_SOURCE_INVENTORY_VERSION);
    assert.equal(fixture.system.population_root, coveragePopulationRoot('system_of_record', systemRecords()));
    assert.deepEqual(verifyCoverageSourceInventory(fixture.system, systemRecords(), {
        trusted_keys: fixture.trusted_keys,
        now: '2026-08-02T00:00:00Z',
        expected_inventory_kind: 'system_of_record',
        expected_source_system_id: 'pas:synthetic-payer',
        expected_mapping_profile_digest: D('3'),
    }).accepted, true);
    const altered = systemRecords();
    altered[1] = { ...altered[1], action_digest: D('9') };
    assert.equal(verifyCoverageSourceInventory(fixture.system, altered, {
        trusted_keys: fixture.trusted_keys,
        now: '2026-08-02T00:00:00Z',
        expected_inventory_kind: 'system_of_record',
        expected_source_system_id: 'pas:synthetic-payer',
        expected_mapping_profile_digest: D('3'),
    }).reason, 'population_root_mismatch');
});
test('reconciles exact CAID/action pairs and signs a report-bound attestation', () => {
    const fixture = signedInputs();
    const result = runCoverageReconciliation({
        run_id: 'coverage-run:2026-07',
        attestation_id: 'coverage-attestation:2026-07',
        relying_party_id: 'payer:example',
        program: PROGRAM,
        period: PERIOD,
        census_digest: D('5'),
        system_of_record: { artifact: fixture.system, records: systemRecords() },
        receipt_population: { artifact: fixture.receipts, records: receiptRecords() },
        generated_at: '2026-08-01T01:00:00Z',
        expires_at: '2026-08-08T01:00:00Z',
        timestamp_anchor: null,
    }, {
        trusted_keys: fixture.trusted_keys,
        now: '2026-08-02T00:00:00Z',
        system_of_record_pin: {
            source_system_id: 'pas:synthetic-payer',
            mapping_profile_digest: D('3'),
        },
        receipt_population_pin: {
            source_system_id: 'emilia-gate:synthetic-payer',
            mapping_profile_digest: D('4'),
        },
    }, {
        issuer_id: 'payer:example',
        key_id: 'key:payer-reconciler',
        private_key: fixture.relyingParty.privateKey,
    });
    assert.equal(result.report['@version'], COVERAGE_RECONCILIATION_REPORT_VERSION);
    assert.deepEqual(result.report.joins, {
        matched: 1,
        effect_without_receipt: 1,
        receipted_without_observation: 1,
        indeterminate: 1,
        system_indeterminate: 0,
        excluded: 1,
        exception: 1,
    });
    // Conservation: the emitted bins sum back to both SIGNED record counts, and
    // the report carries everything a reader needs to re-check the sums.
    assert.equal(result.report.joins.matched + result.report.joins.effect_without_receipt
        + result.report.joins.excluded + result.report.joins.exception
        + result.report.joins.system_indeterminate, result.report.system_of_record.count);
    assert.equal(result.report.joins.matched + result.report.joins.receipted_without_observation
        + result.report.joins.indeterminate, result.report.receipt_population.count);
    assert.deepEqual(result.report.findings.effect_without_receipt.map((entry) => entry.record_id), ['pas:effect:101']);
    assert.deepEqual(result.report.findings.receipted_without_observation.map((entry) => entry.record_id), ['gate:receipt:104']);
    assert.deepEqual(result.report.findings.indeterminate.map((entry) => entry.record_id), ['gate:receipt:105']);
    assert.deepEqual(result.report.findings.system_indeterminate, []);
    assert.equal(result.report.findings.excluded[0].classification_rule_id, 'ep:coverage:excluded:out-of-scope-action-class:1');
    assert.equal(result.attestation.coverage_report_hash, result.report_hash);
    assert.equal(result.attestation.system_of_record.population_root, fixture.system.population_root);
    assert.equal(result.attestation.receipt_population.population_root, fixture.receipts.population_root);
    assert.equal(verifyCoverageReconciliationReportBinding(result.report, result.attestation).accepted, true);
    const alteredReport = structuredClone(result.report);
    alteredReport.findings.effect_without_receipt[0].record_id = 'pas:effect:forged';
    assert.equal(verifyCoverageReconciliationReportBinding(alteredReport, result.attestation).reason, 'coverage_report_hash_mismatch');
    assert.equal(verifyCoverageReconciliationAttestation(result.attestation, {
        trusted_keys: fixture.trusted_keys,
        now: '2026-08-02T00:00:00Z',
        expected_program: PROGRAM,
        expected_census_digest: D('5'),
        expected_relying_party_id: 'payer:example',
        expected_coverage_report_hash: result.report_hash,
    }).accepted, true);
    assert.equal(verifyCoverageReconciliationAttestation(result.attestation, {
        trusted_keys: fixture.trusted_keys,
        now: '2026-08-02T00:00:00Z',
        expected_program: PROGRAM,
        expected_census_digest: D('5'),
        expected_relying_party_id: 'payer:example',
        expected_coverage_report_hash: D('9'),
    }).reason, 'coverage_report_hash_mismatch');
});
test('requires independently controlled source and receipt issuers', () => {
    const fixture = signedInputs();
    const sameIssuerReceipts = signCoverageSourceInventory({
        inventory_id: 'gate:receipts:same-issuer',
        inventory_kind: 'receipt_population',
        source_system_id: 'emilia-gate:synthetic-payer',
        source_operator_id: 'operator:pas-system-of-record',
        period: PERIOD,
        mapping_profile_digest: D('4'),
        issued_at: '2026-08-01T00:05:00Z',
        expires_at: '2026-08-08T00:05:00Z',
    }, receiptRecords(), {
        issuer_id: 'operator:pas-system-of-record',
        key_id: 'key:pas-source',
        private_key: fixture.systemKey.privateKey,
    });
    assert.throws(() => runCoverageReconciliation({
        run_id: 'coverage-run:same-issuer',
        attestation_id: 'coverage-attestation:same-issuer',
        relying_party_id: 'payer:example',
        program: PROGRAM,
        period: PERIOD,
        census_digest: D('5'),
        system_of_record: { artifact: fixture.system, records: systemRecords() },
        receipt_population: { artifact: sameIssuerReceipts, records: receiptRecords() },
        generated_at: '2026-08-01T01:00:00Z',
        expires_at: '2026-08-08T01:00:00Z',
        timestamp_anchor: null,
    }, {
        trusted_keys: fixture.trusted_keys,
        now: '2026-08-02T00:00:00Z',
        system_of_record_pin: {
            source_system_id: 'pas:synthetic-payer',
            mapping_profile_digest: D('3'),
        },
        receipt_population_pin: {
            source_system_id: 'emilia-gate:synthetic-payer',
            mapping_profile_digest: D('4'),
        },
    }, {
        issuer_id: 'payer:example',
        key_id: 'key:payer-reconciler',
        private_key: fixture.relyingParty.privateKey,
    }), /independent source issuers/i);
});
test('refuses a repeated record id and CAID-to-digest conflicts', () => {
    assert.throws(() => coveragePopulationRoot('system_of_record', [
        ...systemRecords(),
        { ...systemRecords()[1], record_id: 'pas:effect:100' },
    ]), /duplicate record id/i);
    const fixture = signedInputs();
    const conflictingReceipts = receiptRecords();
    conflictingReceipts[0] = { ...conflictingReceipts[0], action_digest: D('9') };
    const receiptArtifact = signCoverageSourceInventory({
        inventory_id: 'gate:receipts:conflict',
        inventory_kind: 'receipt_population',
        source_system_id: 'emilia-gate:synthetic-payer',
        source_operator_id: 'operator:emilia-gate',
        period: PERIOD,
        mapping_profile_digest: D('4'),
        issued_at: '2026-08-01T00:05:00Z',
        expires_at: '2026-08-08T00:05:00Z',
    }, conflictingReceipts, {
        issuer_id: 'operator:emilia-gate',
        key_id: 'key:gate-receipts',
        private_key: fixture.receiptKey.privateKey,
    });
    assert.throws(() => runCoverageReconciliation({
        run_id: 'coverage-run:conflict',
        attestation_id: 'coverage-attestation:conflict',
        relying_party_id: 'payer:example',
        program: PROGRAM,
        period: PERIOD,
        census_digest: D('5'),
        system_of_record: { artifact: fixture.system, records: systemRecords() },
        receipt_population: { artifact: receiptArtifact, records: conflictingReceipts },
        generated_at: '2026-08-01T01:00:00Z',
        expires_at: '2026-08-08T01:00:00Z',
        timestamp_anchor: null,
    }, {
        trusted_keys: fixture.trusted_keys,
        now: '2026-08-02T00:00:00Z',
        system_of_record_pin: {
            source_system_id: 'pas:synthetic-payer',
            mapping_profile_digest: D('3'),
        },
        receipt_population_pin: {
            source_system_id: 'emilia-gate:synthetic-payer',
            mapping_profile_digest: D('4'),
        },
    }, {
        issuer_id: 'payer:example',
        key_id: 'key:payer-reconciler',
        private_key: fixture.relyingParty.privateKey,
    }), /CAID.*different action digest/i);
});
test('refuses with a named per-side reason when bin counts do not conserve', () => {
    // The runner calls assertCoveragePopulationConservation on every run with
    // the SIGNED record counts; its verified-input path cannot construct a
    // violation (verifyCoverageSourceInventory already pins records.length to
    // the signed record_count), so the violation is injected through the
    // exported assertion, which is the exact code the runner executes.
    const conserving = {
        matched: 1,
        effect_without_receipt: 1,
        receipted_without_observation: 1,
        indeterminate: 1,
        system_indeterminate: 0,
        excluded: 1,
        exception: 1,
    };
    assert.doesNotThrow(() => assertCoveragePopulationConservation(conserving, {
        system_record_count: 4,
        receipt_record_count: 3,
    }));
    assert.throws(() => assertCoveragePopulationConservation(conserving, {
        system_record_count: 5,
        receipt_record_count: 3,
    }), /population_conservation_violation:system/);
    assert.throws(() => assertCoveragePopulationConservation({ ...conserving, indeterminate: 2 }, {
        system_record_count: 4,
        receipt_record_count: 3,
    }), /population_conservation_violation:receipt/);
});
test('demotes excluded and exception records with unresolved rule ids to system_indeterminate', () => {
    const material = keys();
    const demotedSystemRecords = [
        { record_id: 'pas:effect:100', caid: C('A'), action_digest: D('a'), classification: 'effect' },
        // Missing rule id: schema-valid, but the exclusion cannot stand.
        { record_id: 'pas:effect:102', caid: C('C'), action_digest: D('c'), classification: 'excluded' },
        // Unknown rule id.
        {
            record_id: 'pas:effect:103', caid: C('D'), action_digest: D('d'), classification: 'exception',
            classification_rule_id: 'ep:coverage:exception:not-in-registry:1',
        },
        // Rule id bound to the other classification does not resolve either.
        {
            record_id: 'pas:effect:104', caid: C('G'), action_digest: D('1'), classification: 'excluded',
            classification_rule_id: 'ep:coverage:exception:declared-emergency-override:1',
        },
    ];
    const system = signCoverageSourceInventory({
        inventory_id: 'pas:sor:demotion',
        inventory_kind: 'system_of_record',
        source_system_id: 'pas:synthetic-payer',
        source_operator_id: 'operator:pas-system-of-record',
        period: PERIOD,
        mapping_profile_digest: D('3'),
        issued_at: '2026-08-01T00:05:00Z',
        expires_at: '2026-08-08T00:05:00Z',
    }, demotedSystemRecords, {
        issuer_id: 'operator:pas-system-of-record',
        key_id: 'key:pas-source',
        private_key: material.systemKey.privateKey,
    });
    const receipts = signCoverageSourceInventory({
        inventory_id: 'gate:receipts:demotion',
        inventory_kind: 'receipt_population',
        source_system_id: 'emilia-gate:synthetic-payer',
        source_operator_id: 'operator:emilia-gate',
        period: PERIOD,
        mapping_profile_digest: D('4'),
        issued_at: '2026-08-01T00:05:00Z',
        expires_at: '2026-08-08T00:05:00Z',
    }, receiptRecords(), {
        issuer_id: 'operator:emilia-gate',
        key_id: 'key:gate-receipts',
        private_key: material.receiptKey.privateKey,
    });
    const result = runCoverageReconciliation({
        run_id: 'coverage-run:demotion',
        attestation_id: 'coverage-attestation:demotion',
        relying_party_id: 'payer:example',
        program: PROGRAM,
        period: PERIOD,
        census_digest: D('5'),
        system_of_record: { artifact: system, records: demotedSystemRecords },
        receipt_population: { artifact: receipts, records: receiptRecords() },
        generated_at: '2026-08-01T01:00:00Z',
        expires_at: '2026-08-08T01:00:00Z',
        timestamp_anchor: null,
    }, {
        trusted_keys: material.trusted_keys,
        now: '2026-08-02T00:00:00Z',
        system_of_record_pin: {
            source_system_id: 'pas:synthetic-payer',
            mapping_profile_digest: D('3'),
        },
        receipt_population_pin: {
            source_system_id: 'emilia-gate:synthetic-payer',
            mapping_profile_digest: D('4'),
        },
    }, {
        issuer_id: 'payer:example',
        key_id: 'key:payer-reconciler',
        private_key: material.relyingParty.privateKey,
    });
    assert.deepEqual(result.report.joins, {
        matched: 1,
        effect_without_receipt: 0,
        receipted_without_observation: 1,
        indeterminate: 1,
        system_indeterminate: 3,
        excluded: 0,
        exception: 0,
    });
    assert.deepEqual(result.report.findings.system_indeterminate.map((entry) => [entry.record_id, entry.reclassification_reason]), [
        ['pas:effect:102', 'classification_rule_missing'],
        ['pas:effect:103', 'classification_rule_unresolved'],
        ['pas:effect:104', 'classification_rule_unresolved'],
    ]);
    assert.equal(result.report.joins.matched + result.report.joins.effect_without_receipt
        + result.report.joins.excluded + result.report.joins.exception
        + result.report.joins.system_indeterminate, result.report.system_of_record.count);
});
test('classification_rule_id is covered by the signed population root and forbidden off rule-bearing records', () => {
    const fixture = signedInputs();
    // Tampering only the rule id of a record changes the recomputed root, so
    // the field is proven to ride inside the signed population root.
    const tampered = systemRecords();
    tampered[2] = { ...tampered[2], classification_rule_id: 'ep:coverage:excluded:pre-gate-backfill:1' };
    assert.equal(verifyCoverageSourceInventory(fixture.system, tampered, {
        trusted_keys: fixture.trusted_keys,
        now: '2026-08-02T00:00:00Z',
        expected_inventory_kind: 'system_of_record',
        expected_source_system_id: 'pas:synthetic-payer',
        expected_mapping_profile_digest: D('3'),
    }).reason, 'population_root_mismatch');
    assert.notEqual(coveragePopulationRoot('system_of_record', tampered), coveragePopulationRoot('system_of_record', systemRecords()));
    assert.throws(() => coveragePopulationRoot('system_of_record', [{
            record_id: 'pas:effect:100', caid: C('A'), action_digest: D('a'), classification: 'effect',
            classification_rule_id: 'ep:coverage:excluded:out-of-scope-action-class:1',
        }]), /record is invalid/i);
    for (const classification_rule_id of ['', 'two words', null]) {
        assert.throws(() => coveragePopulationRoot('system_of_record', [{
                record_id: 'pas:effect:100', caid: C('A'), action_digest: D('a'), classification: 'excluded', classification_rule_id,
            }]), /record is invalid/i);
    }
    assert.throws(() => coveragePopulationRoot('receipt_population', [{
            record_id: 'gate:receipt:100', caid: C('A'), action_digest: D('a'), classification: 'receipt',
            classification_rule_id: 'ep:coverage:excluded:out-of-scope-action-class:1',
        }]), /record is invalid/i);
});
test('source verification fails closed without verifier-owned context', () => {
    const fixture = signedInputs();
    assert.equal(verifyCoverageSourceInventory(fixture.system, systemRecords(), {
        trusted_keys: fixture.trusted_keys,
        now: '2026-08-02T00:00:00Z',
    }).reason, 'context_binding_required');
    assert.equal(verifyCoverageSourceInventory(fixture.system, systemRecords(), {
        trusted_keys: fixture.trusted_keys,
        now: '2026-08-09T00:00:00Z',
        expected_inventory_kind: 'system_of_record',
        expected_source_system_id: 'pas:synthetic-payer',
        expected_mapping_profile_digest: D('3'),
    }).reason, 'inventory_expired');
});
/** Sign two populations of short rows and reconcile them. */
function reconcile(effects, receipts, options = {}) {
    const material = keys();
    const records = (rows, classification, time) => rows.map(({ id, action, at, as, rule }) => ({
        record_id: id, caid: C(action.toUpperCase()), action_digest: D(action), classification: as ?? classification,
        ...(rule ? { classification_rule_id: rule } : {}), ...(at ? { [time]: at } : {}),
    }));
    const system = records(effects, 'effect', 'occurred_at');
    const receipt = records(receipts, 'receipt', 'approved_at');
    const sign = (kind, rows, operator, key_id, private_key, mapping) => signCoverageSourceInventory({
        inventory_id: `inventory:${kind}`, inventory_kind: kind, source_system_id: `source:${kind}`, source_operator_id: operator,
        period: PERIOD, mapping_profile_digest: D(mapping), issued_at: '2026-08-01T00:05:00Z', expires_at: '2026-08-08T00:05:00Z',
    }, rows, { issuer_id: operator, key_id, private_key });
    const pin = (kind, mapping) => ({ source_system_id: `source:${kind}`, mapping_profile_digest: D(mapping) });
    const { report, attestation, report_hash } = runCoverageReconciliation({
        run_id: 'coverage-run:repeats', attestation_id: 'coverage-attestation:repeats', relying_party_id: 'payer:example', program: PROGRAM, period: PERIOD,
        census_digest: D('5'),
        system_of_record: { artifact: sign('system_of_record', system, 'operator:pas-system-of-record', 'key:pas-source', material.systemKey.privateKey, '3'), records: system },
        receipt_population: { artifact: sign('receipt_population', receipt, 'operator:emilia-gate', 'key:gate-receipts', material.receiptKey.privateKey, '4'), records: receipt },
        generated_at: '2026-08-01T01:00:00Z', expires_at: '2026-08-08T01:00:00Z', timestamp_anchor: null,
    }, {
        trusted_keys: material.trusted_keys, now: '2026-08-02T00:00:00Z',
        system_of_record_pin: pin('system_of_record', '3'), receipt_population_pin: pin('receipt_population', '4'), ...options,
    }, { issuer_id: 'payer:example', key_id: 'key:payer-reconciler', private_key: material.relyingParty.privateKey });
    assert.equal(verifyCoverageReconciliationReportBinding(report, attestation).accepted, true);
    assert.equal(verifyCoverageReconciliationAttestation(attestation, {
        trusted_keys: material.trusted_keys, now: '2026-08-02T00:00:00Z', expected_program: PROGRAM, expected_census_digest: D('5'),
        expected_relying_party_id: 'payer:example', expected_coverage_report_hash: report_hash,
    }).accepted, true, 'every report still conserves both populations');
    const told = (entries) => entries.map((entry) => [entry.record_id, entry.reason, entry.related_record_id]);
    return {
        report,
        matched: report.findings.matched.map((entry) => [entry.system_record_id, entry.receipt_record_id, entry.approval_order]),
        effects: told(report.findings.effect_without_receipt),
        receipts: told(report.findings.receipted_without_observation),
    };
}
const TEN = (clock) => `2026-07-15T10:${clock}Z`;
test('REGRESSION: one payment made twice is reported, and hides none of the other findings', () => {
    const approved = ['a', 'b', 'c'].map((action) => ({ id: `gate:${action}`, action }));
    const paid = ['a', 'b', 'c', 'd', 'e'].map((action) => ({ id: `bank:${action}`, action }));
    const { report, effects, receipts } = reconcile([...paid, { id: 'bank:b-again', action: 'b' }], approved);
    assert.equal(report.joins.matched, 3);
    assert.deepEqual(effects, [
        ['bank:b-again', 'repeated_effect', 'bank:b'],
        ['bank:d', undefined, undefined],
        ['bank:e', undefined, undefined],
    ]);
    assert.deepEqual(receipts, []);
    assert.deepEqual(report.reasons.effect_without_receipt, { no_receipt: 2, repeated_effect: 1, approved_after_effect: 0 });
});
test('REGRESSION: listing the approval twice does not cover a second payment', () => {
    const { matched, effects, receipts } = reconcile([{ id: 'bank:1', action: 'a' }, { id: 'bank:2', action: 'a' }], [{ id: 'gate:1', action: 'a' }, { id: 'gate:2', action: 'a' }]);
    assert.deepEqual(matched, [['bank:1', 'gate:1', undefined]]);
    assert.deepEqual(effects, [['bank:2', 'repeated_effect', 'bank:1']]);
    assert.deepEqual(receipts, [['gate:2', 'repeated_receipt', 'gate:1']]);
});
test('REGRESSION: a yes that came after the action does not match it', () => {
    const late = reconcile([{ id: 'bank:1', action: 'a', at: TEN('01:00') }], [{ id: 'gate:1', action: 'a', at: TEN('05:00') }]);
    assert.equal(late.report.joins.matched, 0);
    assert.deepEqual(late.effects, [['bank:1', 'approved_after_effect', 'gate:1']]);
    assert.deepEqual(late.receipts, [['gate:1', 'approved_after_effect', 'bank:1']]);
    assert.equal(late.report.reasons.effect_without_receipt.approved_after_effect, 1);
    assert.equal(late.report.reasons.receipted_without_observation.approved_after_effect, 1);
    const intime = reconcile([{ id: 'bank:1', action: 'a', at: TEN('05:00') }], [{ id: 'gate:1', action: 'a', at: TEN('01:00') }]);
    assert.deepEqual(intime.matched, [['bank:1', 'gate:1', 'before_effect']]);
    assert.deepEqual(intime.report.approval_order, { max_clock_skew_ms: 1000, before_effect: 1, within_clock_skew: 0, not_established: 0 });
});
test('REGRESSION: listing a late approval again without its time does not turn it into a good one', () => {
    const paid = [{ id: 'bank:1', action: 'a', at: TEN('01:00') }];
    const { report, effects, receipts } = reconcile(paid, [{ id: 'gate:1', action: 'a', at: TEN('05:00') }, { id: 'gate:2', action: 'a' }]);
    assert.equal(report.joins.matched, 0);
    assert.deepEqual(effects, [['bank:1', 'approved_after_effect', 'gate:1']]);
    assert.deepEqual(receipts, [['gate:1', 'approved_after_effect', 'bank:1'], ['gate:2', 'approved_after_effect', 'bank:1']]);
});
test('an order is claimed only for an effect inside the period that the source signed', () => {
    const run = (occurred, approved) => reconcile([{ id: 'bank:1', action: 'a', at: occurred }], [{ id: 'gate:1', action: 'a', at: approved }]);
    const unknown = { max_clock_skew_ms: 1000, before_effect: 0, within_clock_skew: 0, not_established: 1 };
    // The inventories cover July 2026.
    for (const [occurred, approved] of [['2031-07-15T00:00:00Z', '2030-07-15T00:00:00Z'], ['1999-07-15T00:00:00Z', '1990-07-15T00:00:00Z'], [PERIOD.end, TEN('01:00')]]) {
        assert.deepEqual(run(occurred, approved).report.approval_order, unknown, occurred);
    }
    assert.equal(run(PERIOD.start, '2026-06-30T23:00:00Z').report.approval_order.before_effect, 1, 'an approval may be older than the period');
    // An impossible approval time never makes a late approval a good one.
    assert.deepEqual(run(TEN('01:00'), '2031-07-15T00:00:00Z').effects, [['bank:1', 'approved_after_effect', 'gate:1']]);
});
test('a match that only the clock allowance makes possible says so', () => {
    const { matched, report } = reconcile([{ id: 'bank:1', action: 'a', at: TEN('00:00') }], [{ id: 'gate:1', action: 'a', at: TEN('05:00') }], { max_clock_skew_ms: 300_000 });
    assert.deepEqual(matched, [['bank:1', 'gate:1', 'within_clock_skew']]);
    assert.deepEqual(report.approval_order, { max_clock_skew_ms: 300_000, before_effect: 0, within_clock_skew: 1, not_established: 0 });
});
test('a receipt says when the source lists its action, but not as an effect', () => {
    const rule = 'ep:coverage:excluded:out-of-scope-action-class:1';
    const { report, receipts } = reconcile([
        { id: 'bank:1', action: 'a', as: 'excluded', rule }, { id: 'bank:2', action: 'a', as: 'excluded', rule },
        { id: 'bank:3', action: 'b', as: 'excluded' },
    ], [{ id: 'gate:1', action: 'a' }, { id: 'gate:2', action: 'b' }, { id: 'gate:3', action: 'c' }]);
    assert.deepEqual(receipts, [
        ['gate:1', 'not_classified_as_effect', 'bank:1'], ['gate:2', 'not_classified_as_effect', 'bank:3'], ['gate:3', undefined, undefined],
    ]);
    assert.deepEqual(report.reasons.receipted_without_observation, {
        no_observation: 1, repeated_receipt: 0, approved_after_effect: 0, not_classified_as_effect: 2,
    });
    assert.deepEqual(report.findings.excluded.map((entry) => entry.record_id), ['bank:1', 'bank:2'], 'a repeat alone is no conflict');
});
test('records that need no explanation take no more room than before', () => {
    // A longer record would lower the number that fits into one report, and too many leave no report.
    const { report } = reconcile([{ id: 'bank:1', action: 'a' }, { id: 'bank:2', action: 'b' }], [{ id: 'gate:1', action: 'a' }, { id: 'gate:3', action: 'c' }]);
    assert.deepEqual(report.findings.effect_without_receipt, [{ record_id: 'bank:2', caid: C('B'), action_digest: D('b'), classification: 'effect' }]);
    assert.deepEqual(report.findings.receipted_without_observation, [{ record_id: 'gate:3', caid: C('C'), action_digest: D('c'), classification: 'receipt' }]);
    assert.deepEqual(Object.keys(report.findings.matched[0]).sort(), ['action_digest', 'caid', 'receipt_record_id', 'system_record_id']);
});
test('a report says when it could not tell which came first', () => {
    for (const [effect, receipt] of [[undefined, undefined], [TEN('05:00'), undefined], [undefined, TEN('01:00')]]) {
        const { matched, report } = reconcile([{ id: 'bank:1', action: 'a', at: effect }], [{ id: 'gate:1', action: 'a', at: receipt }]);
        assert.deepEqual(matched, [['bank:1', 'gate:1', undefined]]);
        assert.deepEqual(report.approval_order, { max_clock_skew_ms: 1000, before_effect: 0, within_clock_skew: 0, not_established: 1 });
    }
});
test('clocks may differ by what the relying party allows, and the report says how much that was', () => {
    const run = (occurred, max_clock_skew_ms) => reconcile([{ id: 'bank:1', action: 'a', at: occurred }], [{ id: 'gate:1', action: 'a', at: '2026-07-15T10:05:00.700Z' }], max_clock_skew_ms === undefined ? {} : { max_clock_skew_ms }).report;
    // A source that keeps whole seconds says 10:05:00 for a payment that ran at 10:05:00.900.
    assert.equal(run(TEN('05:00')).joins.matched, 1);
    assert.equal(run(TEN('05:00'), 0).joins.matched, 0);
    assert.equal(run(TEN('04:59')).joins.matched, 0);
    assert.equal(run(TEN('04:00'), 60_700).approval_order.max_clock_skew_ms, 60_700);
    for (const wrong of [-1, 1.5, 300_001, NaN, '1000', null])
        assert.throws(() => run(TEN('05:00'), wrong), /max_clock_skew_ms/);
});
test('of several payments, the first one after the yes is the approved one', () => {
    const { matched, effects, receipts } = reconcile([
        { id: 'bank:1-early', action: 'a', at: TEN('01:00') },
        { id: 'bank:2-approved', action: 'a', at: TEN('06:00') },
        { id: 'bank:3-again', action: 'a', at: TEN('07:00') },
        { id: 'bank:0-undated', action: 'a' },
    ], [{ id: 'gate:1', action: 'a', at: TEN('05:00') }, { id: 'gate:2', action: 'a', at: TEN('08:00') }]);
    assert.deepEqual(matched, [['bank:2-approved', 'gate:1', 'before_effect']]);
    assert.deepEqual(effects, [
        ['bank:0-undated', 'repeated_effect', 'bank:2-approved'],
        ['bank:1-early', 'approved_after_effect', 'gate:1'],
        ['bank:3-again', 'repeated_effect', 'bank:2-approved'],
    ]);
    assert.deepEqual(receipts, [['gate:2', 'repeated_receipt', 'gate:1']]);
});
test('the earliest approval counts, whatever the records are called and whatever lacks a time', () => {
    // The ids are in the reverse order of the times.
    const reversed = reconcile([{ id: 'bank:1', action: 'a', at: TEN('06:00') }, { id: 'bank:2', action: 'a', at: TEN('03:00') }], [{ id: 'gate:1', action: 'a', at: TEN('05:00') }, { id: 'gate:2', action: 'a', at: TEN('02:00') }]);
    assert.deepEqual(reversed.matched, [['bank:2', 'gate:2', 'before_effect']]);
    assert.deepEqual(reversed.effects, [['bank:1', 'repeated_effect', 'bank:2']]);
    assert.deepEqual(reversed.receipts, [['gate:1', 'repeated_receipt', 'gate:2']]);
    const mixed = reconcile([{ id: 'bank:1', action: 'a', at: TEN('05:00') }], [{ id: 'gate:1', action: 'a' }, { id: 'gate:2', action: 'a', at: TEN('01:00') }]);
    assert.deepEqual(mixed.matched, [['bank:1', 'gate:2', 'before_effect']]);
    assert.deepEqual(mixed.receipts, [['gate:1', 'repeated_receipt', 'gate:2']]);
});
test('the clock allowance ends at its last millisecond', () => {
    const run = (occurred, options = {}) => reconcile([{ id: 'bank:1', action: 'a', at: occurred }], [{ id: 'gate:1', action: 'a', at: TEN('05:00.000') }], options);
    for (const [occurred, options, order] of [
        [TEN('05:00.000'), { max_clock_skew_ms: 0 }, 'before_effect'],
        [TEN('04:59.999'), { max_clock_skew_ms: 0 }, null],
        [TEN('04:59.000'), {}, 'within_clock_skew'],
        [TEN('04:58.999'), {}, null],
        [TEN('00:00.000'), { max_clock_skew_ms: 300_000 }, 'within_clock_skew'],
        ['2026-07-15T09:59:59.999Z', { max_clock_skew_ms: 300_000 }, null],
    ]) {
        const { matched } = run(occurred, options);
        assert.deepEqual(matched, order ? [['bank:1', 'gate:1', order]] : [], `${occurred} ${JSON.stringify(options)}`);
    }
});
test('only a receipt covers an effect', () => {
    const { report, matched, effects } = reconcile([{ id: 'bank:1', action: 'a' }], [{ id: 'gate:1', action: 'a', as: 'indeterminate' }]);
    assert.deepEqual(matched, []);
    assert.deepEqual(effects, [['bank:1', undefined, undefined]]);
    assert.equal(report.joins.indeterminate, 1);
});
test('calling the second payment out of scope does not take it out of the report', () => {
    const rule = 'ep:coverage:excluded:out-of-scope-action-class:1';
    const { report, matched } = reconcile([{ id: 'bank:1', action: 'a' }, { id: 'bank:2', action: 'a', as: 'excluded', rule }, { id: 'bank:3', action: 'b', as: 'excluded', rule }], [{ id: 'gate:1', action: 'a' }]);
    assert.deepEqual(matched, [['bank:1', 'gate:1', undefined]]);
    assert.deepEqual(report.findings.excluded.map((entry) => entry.record_id), ['bank:3']);
    assert.deepEqual(report.findings.system_indeterminate.map((entry) => [entry.record_id, entry.reclassification_reason]), [['bank:2', 'classification_conflict']]);
});
test('a population without repeats or times keeps the root it always had', () => {
    // Computed with the code before repeats and times existed. If these move, inventories signed
    // before can no longer be verified.
    assert.equal(coveragePopulationRoot('system_of_record', systemRecords()), 'sha256:4c5934563edc301fa80e6460028b833c427b172ee4132aa6035ec9596a4c93af');
    assert.equal(coveragePopulationRoot('receipt_population', receiptRecords()), 'sha256:24ade612c9ad482ca7a5bd3d33f55537782f1897dab78c610b0f012501b85729');
});
test('a repeat and a time each give the root its newer name', () => {
    const root = (version, records) => riskDigest({ '@version': version, inventory_kind: 'system_of_record', records });
    const effect = { record_id: 'bank:1', caid: C('A'), action_digest: D('a'), classification: 'effect' };
    for (const [records, version] of [
        [[effect], 'EP-COVERAGE-POPULATION-v2'],
        [[effect, { ...effect, record_id: 'bank:2' }], 'EP-COVERAGE-POPULATION-v3'],
        [[{ ...effect, occurred_at: TEN('01:00') }], 'EP-COVERAGE-POPULATION-v3'],
    ]) {
        assert.equal(coveragePopulationRoot('system_of_record', records), root(version, records));
    }
});
test('a time has to be a real one, on the side it belongs to', () => {
    const effect = { record_id: 'bank:1', caid: C('A'), action_digest: D('a'), classification: 'effect' };
    const receipt = { record_id: 'gate:1', caid: C('A'), action_digest: D('a'), classification: 'receipt' };
    const root = (kind, record) => coveragePopulationRoot(kind, [record]);
    assert.match(root('system_of_record', { ...effect, occurred_at: TEN('01:00') }), /^sha256:/);
    assert.notEqual(root('system_of_record', { ...effect, occurred_at: TEN('01:00') }), root('system_of_record', { ...effect, occurred_at: TEN('02:00') }));
    for (const occurred_at of ['yesterday', '2026-02-30T00:00:00Z', 1_784_000_000, null, undefined, '2026-07-15T10:00:00+02:00']) {
        assert.throws(() => root('system_of_record', { ...effect, occurred_at }), /record is invalid/i, String(occurred_at));
    }
    assert.throws(() => root('system_of_record', { ...effect, approved_at: TEN('01:00') }), /record is invalid/i);
    assert.throws(() => root('receipt_population', { ...receipt, occurred_at: TEN('01:00') }), /record is invalid/i);
});
test('a report from before this change can still be bound to its attestation', () => {
    const { report } = reconcile([{ id: 'bank:1', action: 'a' }], [{ id: 'gate:1', action: 'a' }]);
    const older = { ...report, '@version': COVERAGE_RECONCILIATION_REPORT_V2_VERSION };
    const fixture = { '@version': 'EP-COVERAGE-RECONCILIATION-ATTESTATION-v2', coverage_report_hash: D('9') };
    assert.equal(verifyCoverageReconciliationReportBinding(older, fixture).reason, 'coverage_report_hash_mismatch');
    assert.equal(verifyCoverageReconciliationReportBinding({ ...report, '@version': 'EP-COVERAGE-RECONCILIATION-REPORT-v1' }, fixture).reason, 'coverage_report_invalid');
});
test('three thousand repeats of one action are sorted out quickly', () => {
    const many = Array.from({ length: 3_000 }, (_, n) => ({ id: `bank:${String(n).padStart(5, '0')}`, action: 'a' }));
    const started = Date.now();
    const { report } = reconcile(many, [{ id: 'gate:1', action: 'a' }]);
    assert.equal(report.reasons.effect_without_receipt.repeated_effect, 2_999);
    assert.ok(Date.now() - started < 10_000);
});
