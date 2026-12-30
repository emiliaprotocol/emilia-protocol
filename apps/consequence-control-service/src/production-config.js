// SPDX-License-Identifier: Apache-2.0
// Generated from production-config.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import { computeCaid } from '../../../caid/impl/js/caid.mjs';
import { createDefaultActionControlManifest, createTrustedActionFirewall, createProposalToEffectPostgresStore, createPostgresAebDurableConsumptionStore, } from '@emilia-protocol/gate';
import { createProposalToEffect } from '@emilia-protocol/gate/proposal-to-effect';
import { createPostgresProposalToEffectStatusHeadStore, createProposalToEffectStatusVerifier, } from '@emilia-protocol/gate/proposal-to-effect-status';
import { createAebNativeVerificationAttestationAdapter, digestAeb, } from '@emilia-protocol/verify/aeb-adapter-contract';
import { strictJsonGate } from '@emilia-protocol/require-receipt/strict-json';
import { createStaticBearerAuthenticator } from '../../gate-service/src/auth.js';
import { createConsequenceActuatorClient, createGoogleCloudIdentityTokenProvider, } from './actuator-client.js';
const BRIDGE_ADAPTER_ID = 'bridge:native';
const BRIDGE_ADAPTER_VERSION = '1';
const NORMAL_PROFILE = 'github.issue.update.v1';
const PROVIDER_RESPONSE_LOSS_PROFILE = 'github.issue.update.indeterminate-smoke.v1';
const ACTUATOR_RESPONSE_LOSS_PROFILE = 'github.issue.update.actuator-response-loss-smoke.v1';
const ACTION_TYPE = 'github.issue.update.1';
const PROVIDER_RESPONSE_LOSS_OPERATION = 'github.issue.update.indeterminate-smoke.1';
const ACTUATOR_RESPONSE_LOSS_OPERATION = 'github.issue.update.actuator-response-loss-smoke.1';
const ACTION_FIELDS = Object.freeze([
    'action_type', 'owner', 'repo', 'issue_number', 'title', 'body',
]);
const ACTION_DEFINITION = Object.freeze({
    action_type: ACTION_TYPE,
    required_fields: [
        { name: 'owner', type: 'string' },
        { name: 'repo', type: 'string' },
        { name: 'issue_number', type: 'integer' },
        { name: 'title', type: 'string' },
        { name: 'body', type: 'string' },
    ],
    optional_fields: [],
});
const RECOVERY_TOKEN_MIN = 32;
const AEB_DATABASE_READINESS_CONTRACT = '20260723143500';
const PTE_DATABASE_READINESS_CONTRACT = '20260723150000';
const AEB_PRINCIPAL_READINESS_SQL = `
  SELECT
    principal_name,
    expected_recovery,
    tenant_binding_ok,
    role_membership_ok,
    opposite_role_absent,
    rpc_grants_ok,
    schema_objects_ok,
    schema_contract,
    TRUE AS recovery_precision_ok
  FROM ep_aeb_private.principal_readiness($1, $2)
`;
const PTE_PRINCIPAL_READINESS_SQL = `
  SELECT
    principal_name,
    expected_recovery,
    tenant_binding_ok,
    role_membership_ok,
    opposite_role_absent,
    rpc_grants_ok,
    schema_objects_ok,
    schema_contract,
    COALESCE(
      POSITION(
        'HH24:MI:SS.US' IN pg_catalog.pg_get_functiondef(
          pg_catalog.to_regprocedure(
            'proposal_to_effect_private.read_attempt(text,text,text,text,text,text)'
          )
        )
      ) > 0,
      FALSE
    ) AS recovery_precision_ok
  FROM proposal_to_effect_private.principal_readiness($1, $2)
`;
function plainObject(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return false;
    const prototype = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
}
export function parseStrictEnvironmentJson(source, name) {
    if (typeof source !== 'string' || source.length === 0 || source.length > 1024 * 1024
        || !strictJsonGate(source).ok) {
        throw new Error(`${name}_invalid`);
    }
    let parsed;
    try {
        parsed = JSON.parse(source);
    }
    catch {
        throw new Error(`${name}_invalid`);
    }
    if (!plainObject(parsed))
        throw new Error(`${name}_invalid`);
    return parsed;
}
function required(environment, name, max = 1024 * 1024) {
    const value = environment[name];
    if (typeof value !== 'string' || value.length === 0 || value.length > max || value.includes('\0')) {
        throw new Error(`${name}_required`);
    }
    return value;
}
function positiveInteger(environment, name, maximum = Number.MAX_SAFE_INTEGER) {
    const value = required(environment, name, 32);
    if (!/^[1-9][0-9]*$/.test(value))
        throw new Error(`${name}_invalid`);
    const number = Number(value);
    if (!Number.isSafeInteger(number) || number > maximum)
        throw new Error(`${name}_invalid`);
    return number;
}
function githubSlug(value, name) {
    if (typeof value !== 'string'
        || value.length < 1
        || value.length > 100
        || !/^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$/.test(value)) {
        throw new Error(`${name}_invalid`);
    }
    return value;
}
export function createGitHubIssueSelector({ owner, repo, issueNumber, }) {
    const safeOwner = githubSlug(owner, 'github_owner');
    const safeRepo = githubSlug(repo, 'github_repo');
    if (!Number.isSafeInteger(issueNumber) || issueNumber < 1) {
        throw new Error('github_issue_number_invalid');
    }
    return Object.freeze({
        action_type: ACTION_TYPE,
        protocol: 'http',
        method: 'PATCH',
        path: `/repos/${safeOwner}/${safeRepo}/issues/${issueNumber}`,
    });
}
/** What the Gate takes from EMILIA_CONSEQUENCE_GATE_TRUST_JSON. */
export function pinnedGateTrust(trust) {
    return {
        trustedKeys: trust.trustedKeys,
        // Whom a receipt has to be for. An issuer that signs for many customers with one key
        // names the one it means; while this is not set, every such receipt is refused.
        audience: trust.audience,
        keyRegistry: trust.keyRegistry,
        approverKeys: trust.approverKeys,
        rpId: trust.rpId,
        allowedOrigins: trust.allowedOrigins,
        maxAgeSec: trust.maxAgeSec ?? 900,
    };
}
export function createGitHubIssueControlManifest({ owner, repo, issueNumber, }) {
    const selector = createGitHubIssueSelector({ owner, repo, issueNumber });
    return createDefaultActionControlManifest({
        service: {
            name: 'EMILIA managed consequence-control canary',
            issuer: 'https://www.emiliaprotocol.ai',
            manifest_url: 'https://www.emiliaprotocol.ai/.well-known/agent-action-control.json',
        },
        includePassThrough: false,
        extraActions: [{
                id: 'github.issue.update.canary',
                label: 'Configured GitHub issue mutation',
                action_type: ACTION_TYPE,
                risk: 'high',
                receipt_required: true,
                assurance_class: 'class_a',
                max_age_sec: 900,
                match: {
                    protocol: selector.protocol,
                    method: selector.method,
                    path: selector.path,
                },
                execution_binding: {
                    required_fields: [...ACTION_FIELDS],
                },
            }],
    });
}
function secretBytes(environment, name) {
    const value = required(environment, name, 4096);
    let bytes;
    try {
        bytes = Buffer.from(value, 'base64url');
    }
    catch {
        throw new Error(`${name}_invalid`);
    }
    if (bytes.byteLength < 32)
        throw new Error(`${name}_invalid`);
    return bytes;
}
function constantTimeSecret(expected, candidate) {
    if (typeof candidate !== 'string')
        return false;
    const left = crypto.createHash('sha256').update(expected).digest();
    const right = crypto.createHash('sha256').update(candidate).digest();
    return crypto.timingSafeEqual(left, right);
}
export function createAebGateConsumptionAdapter(store) {
    if (!store || store.durable !== true || store.ownershipFenced !== true
        || store.permanentConsumption !== true
        || typeof store.reserve !== 'function' || typeof store.commit !== 'function'
        || typeof store.release !== 'function') {
        throw new TypeError('aeb_gate_consumption_store_invalid');
    }
    const key = (receiptKey) => `gate-receipt:${receiptKey}`;
    return Object.freeze({
        durable: true,
        ownershipFenced: true,
        permanentConsumption: true,
        async reserve(receiptKey) {
            return await store.reserve(key(receiptKey), [`gate-native:${receiptKey}`]) === 'RESERVED';
        },
        async commit(receiptKey) {
            return store.commit(key(receiptKey));
        },
        async release(receiptKey) {
            return store.release(key(receiptKey));
        },
        async consume(receiptKey) {
            const operationKey = key(receiptKey);
            if (await store.reserve(operationKey, [`gate-native:${receiptKey}`]) !== 'RESERVED')
                return false;
            return store.commit(operationKey);
        },
    });
}
function canonicalizeAction(input) {
    if (!plainObject(input) || Object.keys(input).sort().join(',')
        !== [...ACTION_FIELDS].sort().join(',')) {
        throw new Error('github_issue_action_invalid');
    }
    const result = computeCaid(input, {
        suite: 'jcs-sha256',
        definitions: [ACTION_DEFINITION],
    });
    if (!result.caid)
        throw new Error(`github_issue_action_invalid:${result.refusals?.join(',')}`);
    return { action: structuredClone(input), caid: result.caid };
}
function contextValue(storage) {
    const value = storage.getStore();
    if (!value)
        throw new Error('consequence_evidence_context_missing');
    return value;
}
function readinessPrincipal(result, expectedRecovery, expectedContract) {
    if (result?.rowCount !== 1 || result?.rows?.length !== 1)
        return null;
    const row = result.rows[0];
    if (!plainObject(row)
        || typeof row.principal_name !== 'string'
        || row.principal_name.length === 0
        || row.expected_recovery !== expectedRecovery
        || row.tenant_binding_ok !== true
        || row.role_membership_ok !== true
        || row.opposite_role_absent !== true
        || row.rpc_grants_ok !== true
        || row.schema_objects_ok !== true
        || row.recovery_precision_ok !== true
        || row.schema_contract !== expectedContract) {
        return null;
    }
    return row.principal_name;
}
async function verifyPoolPrincipal(pool, tenantId, expectedRecovery) {
    const parameters = [tenantId, expectedRecovery];
    const [aeb, pte] = await Promise.all([
        pool.query(AEB_PRINCIPAL_READINESS_SQL, parameters),
        pool.query(PTE_PRINCIPAL_READINESS_SQL, parameters),
    ]);
    const aebPrincipal = readinessPrincipal(aeb, expectedRecovery, AEB_DATABASE_READINESS_CONTRACT);
    const ptePrincipal = readinessPrincipal(pte, expectedRecovery, PTE_DATABASE_READINESS_CONTRACT);
    return aebPrincipal && aebPrincipal === ptePrincipal ? aebPrincipal : null;
}
export async function verifyDatabasePrincipalSeparation({ executorPool, recoveryPool, tenantId, }) {
    if (!executorPool || !recoveryPool
        || typeof tenantId !== 'string' || tenantId.length === 0)
        return false;
    try {
        const [executorPrincipal, recoveryPrincipal] = await Promise.all([
            verifyPoolPrincipal(executorPool, tenantId, false),
            verifyPoolPrincipal(recoveryPool, tenantId, true),
        ]);
        return executorPrincipal !== null
            && recoveryPrincipal !== null
            && executorPrincipal !== recoveryPrincipal;
    }
    catch {
        return false;
    }
}
export async function createProductionConsequenceControlConfig({ environment = process.env, PoolClass = null, fetchImpl = globalThis.fetch, identityTokenProvider = null, } = {}) {
    const executorDatabaseUrl = required(environment, 'EMILIA_CONSEQUENCE_EXECUTOR_DATABASE_URL');
    const recoveryDatabaseUrl = required(environment, 'EMILIA_CONSEQUENCE_RECOVERY_DATABASE_URL');
    if (executorDatabaseUrl === recoveryDatabaseUrl) {
        throw new Error('consequence_database_identities_must_differ');
    }
    const tenantId = required(environment, 'EMILIA_CONSEQUENCE_TENANT_ID', 256);
    const relyingPartyId = required(environment, 'EMILIA_CONSEQUENCE_RELYING_PARTY_ID', 256);
    const executorId = required(environment, 'EMILIA_CONSEQUENCE_EXECUTOR_ID', 256);
    const principalId = required(environment, 'EMILIA_CONSEQUENCE_PRINCIPAL_ID', 256);
    const apiToken = required(environment, 'EMILIA_CONSEQUENCE_API_TOKEN', 1024);
    const recoveryToken = required(environment, 'EMILIA_CONSEQUENCE_RECOVERY_TOKEN', 1024);
    if (recoveryToken.length < RECOVERY_TOKEN_MIN)
        throw new Error('EMILIA_CONSEQUENCE_RECOVERY_TOKEN_invalid');
    const proposalKey = secretBytes(environment, 'EMILIA_CONSEQUENCE_PROPOSAL_HMAC_KEY');
    const ownerKey = secretBytes(environment, 'EMILIA_CONSEQUENCE_OWNER_HMAC_KEY');
    const trust = parseStrictEnvironmentJson(required(environment, 'EMILIA_CONSEQUENCE_GATE_TRUST_JSON'), 'EMILIA_CONSEQUENCE_GATE_TRUST_JSON');
    const aebConfig = parseStrictEnvironmentJson(required(environment, 'EMILIA_CONSEQUENCE_AEB_CONFIG_JSON'), 'EMILIA_CONSEQUENCE_AEB_CONFIG_JSON');
    const statusConfig = parseStrictEnvironmentJson(required(environment, 'EMILIA_CONSEQUENCE_STATUS_CONFIG_JSON'), 'EMILIA_CONSEQUENCE_STATUS_CONFIG_JSON');
    const approvalEndpoint = required(environment, 'EMILIA_CONSEQUENCE_APPROVAL_ENDPOINT', 2048);
    const approvalToken = required(environment, 'EMILIA_CONSEQUENCE_APPROVAL_TOKEN', 4096);
    const githubOwner = githubSlug(required(environment, 'EMILIA_CONSEQUENCE_GITHUB_OWNER', 100), 'EMILIA_CONSEQUENCE_GITHUB_OWNER');
    const githubRepo = githubSlug(required(environment, 'EMILIA_CONSEQUENCE_GITHUB_REPO', 100), 'EMILIA_CONSEQUENCE_GITHUB_REPO');
    const githubIssueNumber = positiveInteger(environment, 'EMILIA_CONSEQUENCE_GITHUB_ISSUE_NUMBER');
    const ttlSeconds = positiveInteger(environment, 'EMILIA_CONSEQUENCE_PROPOSAL_TTL_SEC', 3600);
    const ResolvedPool = PoolClass ?? (await import('pg')).default.Pool;
    const executorPool = new ResolvedPool({
        connectionString: executorDatabaseUrl,
        max: 4,
        application_name: 'emilia-consequence-executor',
    });
    const recoveryPool = new ResolvedPool({
        connectionString: recoveryDatabaseUrl,
        max: 2,
        application_name: 'emilia-consequence-recovery',
    });
    const storage = new AsyncLocalStorage();
    const aebStore = createPostgresAebDurableConsumptionStore({
        pool: executorPool,
        recoveryPool,
        tenantId,
        relyingPartyId,
        authorizeRecoveryClaim: async (claim) => (constantTimeSecret(recoveryToken, claim?.authorization)
            && contextValue(storage).proposal.operation_id.length > 0),
    });
    const receiptStore = createPostgresAebDurableConsumptionStore({
        pool: executorPool,
        recoveryPool,
        tenantId,
        relyingPartyId: `${relyingPartyId}:receipt-gate`,
        authorizeRecoveryClaim: async () => false,
    });
    const statusHeadStore = createPostgresProposalToEffectStatusHeadStore({
        pool: executorPool,
        tenantId,
        relyingPartyId,
    });
    const consequenceStore = createProposalToEffectPostgresStore({
        pool: executorPool,
        recovery_pool: recoveryPool,
        owner_hmac_sha256_key: ownerKey,
        lease_seconds: 5,
        resolve_binding_digests: () => {
            const { proposal } = contextValue(storage);
            return {
                operation_digest: digestAeb({ operation_id: proposal.operation_id }),
                action_digest: proposal.aeb_action_digest,
                config_digest: proposal.aeb.pinned_config_digest,
            };
        },
        authorize_recovery: async (snapshot) => {
            const { principal, proposal } = contextValue(storage);
            return principal.id === principalId
                && snapshot.tenant_id === tenantId
                && snapshot.request_digest === proposal.consequence.request_digest;
        },
    });
    const identityTokenAudience = required(environment, 'EMILIA_CONSEQUENCE_ACTUATOR_AUDIENCE', 2048);
    const actuatorIdentityTokenProvider = identityTokenProvider
        ?? createGoogleCloudIdentityTokenProvider({
            audience: identityTokenAudience,
        });
    const actuatorClientOptions = {
        endpoint: required(environment, 'EMILIA_CONSEQUENCE_ACTUATOR_ORIGIN', 2048),
        identityTokenAudience,
        identityTokenProvider: actuatorIdentityTokenProvider,
        authorization: required(environment, 'EMILIA_CONSEQUENCE_ACTUATOR_API_TOKEN', 4096),
        tenantId,
        providerId: 'github',
        providerAccountId: githubOwner,
        environment: 'production-smoke',
        owner: githubOwner,
        repo: githubRepo,
        issueNumber: githubIssueNumber,
        envelopeIssuerId: required(environment, 'EMILIA_CONSEQUENCE_ACTUATOR_ENVELOPE_ISSUER_ID', 256),
        envelopeKeyId: required(environment, 'EMILIA_CONSEQUENCE_ACTUATOR_ENVELOPE_KEY_ID', 256),
        envelopePrivateKey: required(environment, 'EMILIA_CONSEQUENCE_ACTUATOR_ENVELOPE_PRIVATE_KEY', 32 * 1024),
        observationIssuerId: required(environment, 'EMILIA_CONSEQUENCE_ACTUATOR_OBSERVATION_ISSUER_ID', 256),
        observationKeyId: required(environment, 'EMILIA_CONSEQUENCE_ACTUATOR_EVIDENCE_KEY_ID', 256),
        observationPublicKey: required(environment, 'EMILIA_CONSEQUENCE_ACTUATOR_EVIDENCE_PUBLIC_KEY', 32 * 1024),
        requestTimeoutMs: positiveInteger(environment, 'EMILIA_CONSEQUENCE_ACTUATOR_TIMEOUT_MS', 30_000),
        fetchImpl,
        allowInsecureLoopback: environment.NODE_ENV === 'test'
            && environment.EMILIA_CONSEQUENCE_ACTUATOR_ALLOW_INSECURE_HTTP_FOR_TESTS === 'true',
    };
    const normalActuatorClient = createConsequenceActuatorClient({
        ...actuatorClientOptions,
        operation: ACTION_TYPE,
    });
    const providerResponseLossActuatorClient = createConsequenceActuatorClient({
        ...actuatorClientOptions,
        operation: PROVIDER_RESPONSE_LOSS_OPERATION,
    });
    const actuatorResponseLossActuatorClient = createConsequenceActuatorClient({
        ...actuatorClientOptions,
        operation: ACTUATOR_RESPONSE_LOSS_OPERATION,
    });
    const adapter = createAebNativeVerificationAttestationAdapter({
        id: BRIDGE_ADAPTER_ID,
        version: BRIDGE_ADAPTER_VERSION,
    });
    const adapters = Object.freeze({ [BRIDGE_ADAPTER_ID]: adapter });
    const statusVerifier = createProposalToEffectStatusVerifier({
        authorityPin: statusConfig.authority_pin,
        targetMapper: ({ expected }) => ({
            type: 'receipt',
            id: expected.artifact_ref,
            digest: expected.evidence_digest,
            usage: 'authorization',
        }),
        certificateResolver: () => statusConfig.certificate,
        statusHeadStore,
        // This is an authenticated, tenant-bound lookup for the exact native
        // replay unit. Atomic reserve immediately afterwards still closes races.
        consumptionStateResolver: async ({ expected }) => ({
            authenticated: true,
            consumed: await aebStore.hasReplayFence(expected.replay_unit),
        }),
    });
    const gate = createTrustedActionFirewall({
        manifest: createGitHubIssueControlManifest({
            owner: githubOwner,
            repo: githubRepo,
            issueNumber: githubIssueNumber,
        }),
        store: createAebGateConsumptionAdapter(receiptStore),
        ...pinnedGateTrust(trust),
    });
    const profile = (id) => ({
        id,
        action_type: ACTION_TYPE,
        selector: createGitHubIssueSelector({
            owner: githubOwner,
            repo: githubRepo,
            issueNumber: githubIssueNumber,
        }),
        required_fields: [...ACTION_FIELDS],
        authorization: {
            authorization_endpoint: approvalEndpoint,
            flow: 'EP-APPROVAL-v1',
        },
        aeb_requirement_ref: required(environment, 'EMILIA_CONSEQUENCE_AEB_REQUIREMENT_REF', 256),
        ttl_sec: ttlSeconds,
        canonicalize_action: canonicalizeAction,
    });
    const controller = createProposalToEffect({
        gate,
        proposal_integrity: { hmac_sha256_key: proposalKey },
        consequence: {
            tenant_id: tenantId,
            provider_id: 'github',
            provider_account_id: githubOwner,
            environment: 'production-smoke',
            executor_id: executorId,
            store: consequenceStore,
        },
        profiles: {
            [NORMAL_PROFILE]: profile(NORMAL_PROFILE),
            [PROVIDER_RESPONSE_LOSS_PROFILE]: profile(PROVIDER_RESPONSE_LOSS_PROFILE),
            [ACTUATOR_RESPONSE_LOSS_PROFILE]: profile(ACTUATOR_RESPONSE_LOSS_PROFILE),
        },
        aeb: {
            config: aebConfig,
            adapters,
            store: aebStore,
            resolve_artifacts: () => structuredClone(contextValue(storage).evidence.artifacts),
            currentStatusResolver: ({ leg }) => {
                const entry = contextValue(storage).evidence.statuses[leg.artifact_ref];
                if (!plainObject(entry) || !Object.hasOwn(entry, 'artifact')) {
                    throw new Error('status_artifact_missing');
                }
                return structuredClone(entry.artifact);
            },
            statusVerifier,
            verify_provider_evidence: ({ evidence, expected }) => {
                const { proposal } = contextValue(storage);
                const client = proposal.profile_id === PROVIDER_RESPONSE_LOSS_PROFILE
                    ? providerResponseLossActuatorClient
                    : proposal.profile_id === ACTUATOR_RESPONSE_LOSS_PROFILE
                        ? actuatorResponseLossActuatorClient
                        : normalActuatorClient;
                return client.verifyProviderEvidence({
                    evidence,
                    expected,
                    action: proposal.action,
                });
            },
        },
    });
    const principal = Object.freeze({ id: principalId });
    const authenticateRequest = createStaticBearerAuthenticator(apiToken, principal);
    return {
        controller,
        authenticateRequest,
        authorizeProfile: async (candidate, profileId, action) => {
            if (candidate?.id !== principalId
                || ![
                    NORMAL_PROFILE,
                    PROVIDER_RESPONSE_LOSS_PROFILE,
                    ACTUATOR_RESPONSE_LOSS_PROFILE,
                ].includes(profileId))
                return false;
            try {
                const normalized = canonicalizeAction(action);
                return normalized.action.owner === githubOwner
                    && normalized.action.repo === githubRepo
                    && normalized.action.issue_number === githubIssueNumber;
            }
            catch {
                return false;
            }
        },
        effectForProfile: async ({ profile_id: profileId }) => (profileId === PROVIDER_RESPONSE_LOSS_PROFILE
            ? providerResponseLossActuatorClient.effect
            : profileId === ACTUATOR_RESPONSE_LOSS_PROFILE
                ? actuatorResponseLossActuatorClient.effect
                : profileId === NORMAL_PROFILE
                    ? normalActuatorClient.effect
                    : null),
        requesterAuthorization: async () => `Bearer ${approvalToken}`,
        lookupAttempt: async ({ lookup }) => {
            const reference = await consequenceStore.lookup(lookup);
            return reference ? consequenceStore.read(reference) : null;
        },
        recoverAttempt: async ({ attempt }) => {
            const recovered = await consequenceStore.recover(attempt);
            if (!recovered.recovered) {
                throw new Error('reason' in recovered
                    ? recovered.reason
                    : 'consequence_attempt_recovery_failed');
            }
            return {
                tenant_id: attempt.tenant_id,
                attempt_id: attempt.attempt_id,
                owner: recovered.owner,
            };
        },
        aebRecoveryAuthorization: async () => recoveryToken,
        withEvidenceContext: async (input, work) => (storage.run(structuredClone(input), work)),
        readiness: async () => {
            const databaseReady = await verifyDatabasePrincipalSeparation({
                executorPool,
                recoveryPool,
                tenantId,
            });
            if (!databaseReady)
                return { ok: false };
            try {
                const ready = await Promise.all([
                    normalActuatorClient.ready(),
                    providerResponseLossActuatorClient.ready(),
                    actuatorResponseLossActuatorClient.ready(),
                ]);
                return { ok: ready.every(Boolean) };
            }
            catch {
                return { ok: false };
            }
        },
        close: async () => {
            await Promise.allSettled([executorPool.end(), recoveryPool.end()]);
        },
    };
}
export default createProductionConsequenceControlConfig;
