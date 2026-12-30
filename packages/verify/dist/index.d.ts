/**
 * @emilia-protocol/verify — Zero-Dependency Trust Verification
 *
 * Verify EP trust receipts, Merkle anchors, and commitment proofs
 * using ONLY Node.js built-in crypto. No EP infrastructure required.
 *
 * This is the core primitive that makes EP a protocol, not an API.
 * Anyone can verify. No account. No API key. Just math.
 *
 * @license Apache-2.0
 */
import { canonicalizeStrictJson } from './strict-json.js';
type Obj = Record<string, any>;
export { AGENTROA_DRAFT, verifyAgentROA } from './agentroa.js';
export * from './canonical-action-identifier.js';
export { AUTHORITY_PROGRAM_VERSION, AUTHORITY_PROGRAM_DOMAIN, AUTHORITY_STAGE_RECEIPT_VERSION, AUTHORITY_STAGE_RECEIPT_DOMAIN, AUTHORITY_PROGRAM_RESULT_VERSION, authorityProgramDigest, authorityStageReceiptDigest, deriveAuthorityProgramPredecessors, verifyAuthorityProgram, } from './authority-program.js';
export * from './aeb-adapter-contract.js';
export * from './aeb-acceptance-profile.js';
export * from './aeb-execution-conditions.js';
export * from './aeb-aps-adapter.js';
export * from './aeb-consequence-conformance.js';
export * from './aeb-mcgraw-delegation-adapter.js';
export * from './aeb-oauth-transaction-challenge-adapter.js';
export * from './aeb-discovery-permit-adapter.js';
export * from './aeb-wimse-oauth-adapter.js';
export * from './authorization-server-confirmation.js';
export * from './authorization-bundle.js';
export * from './oauth-rar-authorization-binding.js';
export * from './aadp-authorization-artifact.js';
export * from './policy-decision-evidence.js';
export * from './aeb-native-adapters.js';
export * from './aeb-oasnt-adapter.js';
export * from './aeb-chap-adapter.js';
export * from './aeb-psea-adapter.js';
export * from './fido-ap2-bridge.js';
export * from './a2a-receipt-binding.js';
export * from './ap2-native-adapter.js';
export * from './a2a-evidence-challenge.js';
export * from './memory-projection.js';
export * from './portable-state-handoff.js';
export * from './soma-cogobj-profile.js';
export * from './agent-edge-continuity.js';
export * from './discovery-permit-contract.js';
export { COSE_ENCODING_PROFILE, CBOR_DETERMINISTIC_ORDER, COSE_RECEIPT_CONTENT_TYPE, COSE_ALG_EDDSA, COSE_HEADER_EP_CAID, encodeDeterministicCbor8949, decodeDeterministicCbor8949, receiptToCborBytes, receiptFromCborBytes, receiptActionCaid, buildReceiptCoseSign1, verifyReceiptCoseSign1, } from './receipt-cose-encoding.js';
export * from './scitt-statement.js';
export * from './fips-mode.js';
export * from './status.js';
export * from './gate-qualification.js';
export * from './gate-qualification-promptfoo.js';
export * from './claim-assurance.js';
export { OUTCOME_ATTESTATION_VERSION, OUTCOME_ATTESTATION_DOMAIN, OUTCOME_BINDING_VERSION, OUTCOME_BINDING_RESULT_VERSION, OUTCOME_OBSERVATION_VERSION, OUTCOME_OBSERVATION_DOMAIN, OUTCOME_BINDING_SET_VERSION, OUTCOME_BINDING_SET_RESULT_VERSION, OUTCOME_BINDING_OUTCOMES, buildOutcomeAttestation, buildOutcomeObservation, verifyOutcomeAttestation, verifyOutcomeObservation, verifyOutcomeObservationSet, observedEffectsDigest, outcomeBindingResultCore, outcomeBindingResultDigest, outcomeBindingSetResultDigest, trustReceiptDigest, verifyOutcomeBindingResultDigest, } from './outcome-binding.js';
export { EP_SD_VERSION, EP_SD_PRESENTATION_VERSION, EP_SD_COMMIT_DOMAIN, EP_SD_BINDING_DOMAIN, EP_SD_COMMIT_MARKER_PREFIX, EP_SD_MIN_SALT_BYTES, NON_REDACTABLE_PATHS, sdCommitmentDigest, sdPresentationBindingDigest, prepareSelectiveDisclosure, createSelectiveDisclosurePresentation, verifySelectiveDisclosurePresentation, } from './receipt-selective-disclosure.js';
export { ORPRG_JSON_JCS_PROFILE, ORPRG_ACTION_PROFILE, computeOrprgActionDigest, verifyOrprgJsonJcsPermit, verifyOrprgJsonJcsPermitAsync, createOrprgAecVerifier, } from './orprg.js';
declare const canonicalize: typeof canonicalizeStrictJson;
/**
 * EP canonicalization profile (RFC 8785 / JCS over an I-JSON profile).
 *
 * canonicalize() is byte-identical to RFC 8785 JCS for the value subset EP signs:
 * strings, booleans, null, arrays, objects, and SAFE INTEGERS. It deliberately
 * does NOT support non-integer reals: ECMAScript and Python/Go serialize floats
 * differently (e.g. 2400000.0 -> "2400000" vs "2400000.0"), so a raw JSON float
 * in signed material would canonicalize to different bytes across implementations
 * and break cross-language verification. EP therefore requires non-integer
 * quantities to be STRING-encoded (financial amounts already are), eliminating the
 * floating-point canonicalization hazard entirely.
 *
 * isCanonicalizable() lets an issuer assert a value is within the profile BEFORE
 * signing. It is a pure predicate (no throw), so it is safe to call anywhere.
 * Returns true iff every scalar is a string, boolean, null, or safe integer.
 */
export declare function isCanonicalizable(value: any): boolean;
/**
 * Legacy context digest, retained for callers inspecting historical records.
 * It does not prove approval order: contexts can be prepared before signing.
 * Strong quorum ordering uses completedSignoffHash from quorum.js instead.
 */
export declare function contextChainHash(context: any): string;
export { canonicalize };
export { verifyRevocation, isRevoked, REVOCATION_VERSION } from './revocation.js';
export { verifyProvenanceOffline, PROVENANCE_VERSION } from './provenance.js';
export { verifyTimeAttestation, TIME_ATTESTATION_VERSION } from './time-attestation.js';
export { verifyEvidenceRecord, verifyEvidenceRecordAgile, EVIDENCE_RECORD_VERSION } from './evidence-record.js';
export { SIGNATURE_AGILITY_VERSION, AGILE_SIGNATURE_ALGORITHMS, AGILITY_REASONS, ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SECRET_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES, loadDefaultAgilityMldsaBackend, signAgile, signAgileSet, verifyAgileSignature, verifyAgileSignatureSet } from './pq-signature-agility.js';
export { REATTESTATION_VERSION, createReattestation, verifyReattestationChain } from './evidence-record.js';
export { HYBRID_RECEIPT_PROFILE, HYBRID_RECEIPT_REQUIRED_ALGORITHMS, HYBRID_RECEIPT_REASONS, hybridReceiptSignedMaterial, hybridReceiptSignedBytes, verifyHybridReceipt, verifyReceiptOfAnyProfile, LOG_CHECKPOINT_HYBRID_PROFILE, LOG_CHECKPOINT_HYBRID_REQUIRED_ALGORITHMS, LOG_CHECKPOINT_HYBRID_REASONS, LOG_CHECKPOINT_HYBRID_MERKLE_ALG, logCheckpointSignedFields, logCheckpointHybridSignedMaterial, logCheckpointHybridSignedBytes, verifyLogCheckpointHybridProof, } from './receipt-hybrid.js';
export { verifyCheckpointConsistency, CONSISTENCY_ALG } from './consistency.js';
export { verifyWitnessCosignature, requireWitnessQuorum, witnessSigningDigest, WITNESS_VERSION, WITNESS_DOMAIN_TAG, } from './witness.js';
export { verifyTimestampProof, TIMESTAMP_PROOF_ALG } from './timestamp-proof.js';
export { evaluateCurrency, CURRENCY_VERSION, CURRENCY_STATUS, CURRENCY_REASON, } from './currency.js';
export { verifyConsumptionProof, ReferenceConsumptionTree, CONSUMPTION_PROFILE, CONSUMPTION_LEAF_DOMAIN, SMT_DEPTH, } from './consumption-proof.js';
export { validateInitiatorAttestation, neutralizeStatement, normalizeDigest, bindInto as bindInitiatorAttestation, INITIATOR_ATTESTATION_VERSION, INITIATOR_ATTESTATION_FIELD, INITIATOR_STATEMENT_MAX, } from './initiator-attestation.js';
export { BIDI_CODEPOINTS, INVISIBLE_CODEPOINTS, isControlCodepoint, isHostileCodepoint, escapeCodepoint, scanHostileText, hasHostileText, scanHostileDeep, formatCodepoints, } from './hostile-text.js';
export { validateSurfaceBinding, bindSurfaceInto, receiptSurfaceBinding, verifySurfaceBinding, normalizeSurfaceDigest, SURFACE_BINDING_VERSION, SURFACE_BINDING_FIELD, } from './surface-binding.js';
export declare const MERKLE_V2_ALG = "EP-MERKLE-v2";
/**
 * Verify an EP receipt document.
 *
 * Performs up to three independent checks:
 *   1. Version — document format is EP-RECEIPT-v1
 *   2. Signature — Ed25519 over the canonical payload
 *   3. Anchor (if present) — Merkle proof reconstructs the claimed root. An
 *      anchor that is present but incomplete is invalid, not skipped.
 *
 * @param {object} doc - EP receipt document (EP-RECEIPT-v1)
 * @param {string} publicKeyBase64url - Signer's Ed25519 public key (base64url SPKI DER)
 * @returns {{ valid: boolean, checks: { version: boolean, signature: boolean, anchor: boolean|null }, error?: string }}
 */
export declare function verifyReceipt(doc: any, publicKeyBase64url: string, opts?: any): Obj;
/**
 * Verify a Merkle inclusion proof.
 *
 * @param {string} leafHash - hex SHA-256 of the receipt
 * @param {Array<{hash: string, position: 'left'|'right'}>} proof - proof steps
 * @param {string} expectedRoot - hex expected Merkle root
 * @returns {boolean}
 */
export declare function verifyMerkleAnchor(leafHash: string, proof: any[], expectedRoot: string, opts?: any): boolean;
/** The Class A signature algorithms this verifier can dispatch on. */
export declare const WEBAUTHN_SIGNATURE_ALGORITHMS: readonly ["ES256", "ML-DSA-65"];
export type WebAuthnSignatureAlgorithm = (typeof WEBAUTHN_SIGNATURE_ALGORITHMS)[number];
/**
 * Name the signature algorithm an enrolled Class A credential is for, read
 * from the KEY itself (SPKI DER, base64url) rather than from any caller- or
 * document-supplied label. Returns null for anything outside the closed set,
 * which every caller must treat as a refusal.
 */
export declare function webauthnSignatureAlgorithm(approverPublicKeySpkiB64u: unknown): WebAuthnSignatureAlgorithm | null;
/**
 * Verify a Class A (approver-held key) signoff fully offline.
 *
 * What this proves with pure math, no network, no EP server:
 *   - the WebAuthn challenge the device signed equals
 *     SHA-256(JCS(context)) for the EXACT context in the signoff — which
 *     binds the action hash, decision, nonce, approver, and validity window;
 *   - the signature verifies against the approver's enrolled key, under the
 *     algorithm that key is for (ES256 today; ML-DSA-65 is implemented and
 *     refuses cleanly until an authenticator that can produce one exists);
 *   - the authenticator asserted user presence AND user verification
 *     (a human with the biometric/PIN was there);
 *   - (if rpId supplied) the assertion was scoped to the expected relying
 *     party.
 *
 * What it does NOT prove (EP draft §6.3): that the key wasn't revoked
 * after commit time, or what the human SAW when they signed (§11.3).
 *
 * @param {object} signoff - {
 *   context: object,            // the canonical Authorization Context
 *   webauthn: {
 *     authenticator_data: string,  // b64u
 *     client_data_json: string,    // b64u
 *     signature: string,           // b64u (DER ECDSA)
 *   }
 * }
 * `opts.mode` selects the verification posture:
 *   - 'relying-party': an authoritative relying-party check. `rpId` AND
 *     `allowedOrigins` are REQUIRED; omitting either fails the verdict with
 *     'rp_pins_required' and `checks.rp_id_hash === false`. This makes it
 *     impossible for a caller that intends an authoritative check to silently
 *     skip origin/rp scoping by forgetting the pins.
 *   - 'offline-integrity' (default): today's portable integrity check —
 *     challenge/action/nonce binding, ceremony type, UP/UV flags, and the
 *     device signature are verified; origin is asserted only when the caller
 *     supplies pins, and `checks.rp_id_hash` stays null when unpinned.
 *
 * `opts.alg` optionally PINS the expected signature algorithm ('ES256' or
 * 'ML-DSA-65'). Omitted, the algorithm is read from the enrolled key. Supplied
 * and contradicted by the key, the verdict is a named refusal
 * ('signature_algorithm_mismatch') -- the pin is never narrowed to whatever
 * was presented.
 *
 * `opts.agility` is passed through to EP-SIG-AGILITY-v1 for the ML-DSA-65
 * path only (e.g. an injected `mldsaBackend`). It has no effect on ES256.
 *
 * @param {string} approverPublicKeySpkiB64u - enrolled key, SPKI DER b64u
 * @param {{ rpId?: string, allowedOrigins?: string[], mode?: 'relying-party'|'offline-integrity', alg?: 'ES256'|'ML-DSA-65', agility?: object }} [opts]
 * @returns {{ valid: boolean, checks: object, error?: string }}
 */
export declare function verifyWebAuthnSignoff(signoff: any, approverPublicKeySpkiB64u: string, opts?: any): Obj;
/**
 * Verify an EP commitment proof (EP-PROOF-v1).
 *
 * The Ed25519 signature covers the canonical JSON of the whole document without
 * its `signature` member. The claim, the commitment and the end date are
 * therefore what the signer signed; changing any of them breaks the signature.
 * They are read only after the signature verified, and a result that is not
 * valid carries no claim.
 *
 * @param {object} proof - EP commitment proof document (EP-PROOF-v1)
 * @param {string} publicKeyBase64url - Entity's Ed25519 public key
 * @param {{ allowUnsigned?: boolean }} options - allowUnsigned checks the structure
 *   and the stated end date of a document without signature and key. Its result
 *   says `signed: false`: nobody vouches for anything in it.
 * @returns {{ valid: boolean, claim: object|null, signed?: boolean, expires_at?: string|null, error?: string }}
 */
export declare function verifyCommitmentProof(proof: any, publicKeyBase64url?: string | null | undefined, options?: any): Obj;
/**
 * Verify an EP receipt bundle.
 *
 * @param {object} bundle - EP-BUNDLE-v1 format
 * @param {string} publicKeyBase64url - Entity's Ed25519 public key
 * @returns {{ valid: boolean, total: number, verified: number, failed: string[] }}
 */
export declare function verifyReceiptBundle(bundle: any, publicKeyBase64url: string): Obj;
/**
 * Audit an approver-directory update before it is installed.
 *
 * A retroactive `valid_to` narrowing is not equivalent to compromise: historical
 * verification deliberately evaluates the key at the claimed issuance time.
 * Operators therefore MUST mark a stolen or suspect key with `compromised_at`.
 * This transition guard makes that easy-to-miss distinction executable.
 *
 * `now` is mandatory so the audit never consults an ambient process clock.
 * Planned future expiry changes are allowed. A past-dated narrowing without
 * `compromised_at` fails unless the caller explicitly records the exceptional
 * `allowRetroactiveExpiryWithoutCompromise` override.
 */
export declare function auditApproverKeyDirectoryTransition(previousApproverKeys: Obj, nextApproverKeys: Obj, opts?: Obj): Obj;
/**
 * Verify a Trust Receipt (I-D Section 6.2) fully offline — the Section 6.3
 * algorithm. All six steps; fails closed on any missing input.
 *
 * @param {object} receipt - Section 6.2 Trust Receipt
 * @param {object} opts
 * @param {Record<string, {approver_id:string, public_key:string, key_class?:string, valid_from?:string, valid_to?:string, compromised_at?:string|null}>} [opts.approverKeys]
 *   - pinned approver key entries by approver_key_id (or a directory extract).
 * @param {Record<string, object>} [opts.previousApproverKeys]
 *   OPT-IN directory-transition guard. When supplied, verification fails closed
 *   if an already-pinned key's `valid_to` was narrowed into the past without a
 *   `compromised_at` marker. Requires `opts.now`. Planned future rotations pass.
 * @param {boolean} [opts.allowRetroactiveExpiryWithoutCompromise=false]
 *   Explicit exceptional override for a relying party that has independently
 *   established that a retroactive directory correction was not a compromise.
 * @param {string} [opts.now] - optional relying-party clock used to reject
 *   presenter-claimed issuance, signoff, or consumption after the decision time; evaluate
 *   current-mode key status, audit directory transitions, and validate dated
 *   revocation evidence. Required when `verificationMode` is `current`.
 * @param {'historical'|'current'} [opts.verificationMode='historical']
 *   Historical mode verifies authenticity at claimed issuance time. Current
 *   mode additionally requires every signing key to remain current at
 *   `opts.now`; it is the minimum mode for a current reliance decision.
 * @param {string} [opts.logPublicKey] - trusted log Ed25519 key (base64url SPKI DER)
 * @param {boolean} [opts.strict=false] - require deployment-grade strict checks
 * @param {string} [opts.rpId] - expected WebAuthn RP ID when strict mode sees Class-A signoffs
 * @param {string} [opts.expectedPolicyHash] - expected policy hash when strict mode is enabled
 * @param {boolean} [opts.allowLegacyMerkle] - DORMANT opt-in: verify pre-v2
 *   (sorted-pair, undomain-separated) Merkle inclusion. Never the default; never
 *   used by production gates.
 * @param {boolean} [opts.allowLegacyTrustReceiptMerkle] - alias of allowLegacyMerkle
 * @param {{tree_size:number, root_hash:string, consistency_proof:string[]}} [opts.priorCheckpoint]
 *   OPT-IN append-only check: a checkpoint head this verifier previously
 *   OBSERVED and pinned, plus the RFC 6962 consistency proof from that head to
 *   the receipt's checkpoint (obtained from the log; EP-MERKLE-v2 branch
 *   hashing). When set, verification adds a fail-closed `checks.consistency`
 *   gate. NOTE (honesty): this proves append-only consistency between two
 *   observed heads only; it does NOT establish currency or split-view honesty
 *   by itself (that needs independent witnesses).
 *
 * The evidence options below are additive and fail closed. Each active check
 * adds one member to `checks` and folds into `valid` by conjunction. The
 * always-present `decision_scope` is deliberately separate: it prevents an
 * offline authenticity verdict from being misread as current admission or
 * replay prevention.
 *
 * @param {{cosignatures:object[], pinnedWitnessKeys:Array<{witness_id:string,public_key:string}>, k:number}} [opts.witnessQuorum]
 *   OPT-IN (EP-WITNESS-v1): require >= k DISTINCT pinned witnesses to have
 *   validly cosigned the receipt's checkpoint head. Adds fail-closed
 *   `checks.witness_quorum` and surfaces the full quorum report as
 *   result.witness_quorum. HONESTY: proves k trusted witnesses attested to ONE
 *   head (local single-view); it does NOT prove no different head was shown
 *   elsewhere (that cross-view gossip is the deployment's responsibility).
 *   Fail-closed: missing receipt checkpoint, bad k, or < k distinct valid
 *   cosignatures each refuse.
 * @param {{token:(string|Buffer), pinnedTsaKeys:(string|string[]|object), expectedDigest?:(string|Buffer)}} [opts.timestampProof]
 *   OPT-IN (RFC 3161): verify a TSA timestamp token about THIS receipt against a
 *   PINNED TSA key. The verifier derives the digests such a token may cover from
 *   the receipt itself: its action hash, its EP-MERKLE-v2 leaf hash, or the root
 *   of its signed checkpoint. `expectedDigest` is optional and can only pick one
 *   of the three; any other value is refused (`digest_not_derived_from_receipt`).
 *   Adds fail-closed `checks.timestamp_proof` and surfaces result.timestamp_proof
 *   (tsa_key_id, gen_time, bound_to, reason). HONESTY: proves a TSA asserted the
 *   digest existed at gen_time; it does NOT prove the action was correct or
 *   authorized and is authentic-as-of-token only (says nothing about current
 *   TSA-cert validity).
 * @param {boolean} [opts.requireTimestampProof=false]
 *   Require trusted-time evidence regardless of action type. Current-mode
 *   financial actions at or above USD 100,000 require it automatically.
 * @param {object[]} [opts.revocationStatements]
 *   Exact-target EP revocation statements. A valid statement refuses; an
 *   invalid exact-target statement is indeterminate and also refuses. Absence
 *   leaves current revocation status unknown.
 * @param {object} [opts.revokerKeys]
 *   Pinned revoker keys used for `revocationStatements`.
 * @param {Record<string, number>} [opts.webauthnSignCounts]
 *   Previously stored counters keyed by approver key ID.
 * @param {'observe'|'enforce'} [opts.webauthnCounterPolicy='observe']
 *   Observe or fail closed on a non-advancing, nonzero WebAuthn counter.
 * @param {{now?:(number|string|Date), maxStalenessSeconds?:number, freshHead?:object, freshHeadRequired?:boolean, authentic_as_of_commit?:boolean}} [opts.currency]
 *   OPT-IN (EP-CURRENCY-v1): evaluate currency-at-T. Adds `checks.currency`,
 *   which passes ONLY when a supplied recent non-revoking signed head proves
 *   status `fresh`; BOTH `stale` and the honest offline default `unknown` fail
 *   this opted-in gate (fail-closed: absence of proof of freshness does not
 *   pass). The full two-axis result is surfaced as result.currency. HONESTY:
 *   offline verification can NEVER prove currency; `authentic_as_of_commit` is a
 *   separate axis from `currency_at_T`.
 * @param {object} [opts.consumptionProof]
 *   OPT-IN (EP-SMT-CONSUME-v1): a third-party bundle proving a one-time nonce
 *   went absent -> present exactly once across two append-only-linked heads.
 *   The nonce must be this receipt's `consumption.nonce`, and must equal the
 *   `authorization_instance` wherever the approvers signed one. Adds fail-closed
 *   `checks.consumption` and surfaces result.consumption, whose
 *   `nonce_signed_by_approvers` says whether the approvers signed that number or
 *   only the log did. HONESTY: proves the tree-shaped consumption facts only;
 *   checkpoint SIGNATURES are the caller's responsibility and it does NOT
 *   establish currency of the later head.
 * @param {boolean} [opts.requireInitiatorAttestation]
 *   OPT-IN (EP-INITIATOR-ATTESTATION-v1): when true, structurally validate the
 *   self-asserted initiating-software attestation at
 *   receipt.action.initiator_software. Adds fail-closed
 *   `checks.initiator_attestation` (absent or malformed => false) and surfaces
 *   result.initiator_attestation. HONESTY: says WHICH software asked; it does
 *   NOT prove the software behaved (labels are self-asserted).
 * @returns {{ valid:boolean, checks:object, errors:string[], decision_scope:object, attestation:{ present:boolean, consistent:boolean, issues:string[] }, strict:{ enabled:boolean, valid:boolean, checks:object, errors:string[] }, witness_quorum?:object, timestamp_proof?:object, revocation?:object, currency?:object, consumption?:object, initiator_attestation?:object }}
 *   `attestation` is the PIP-007 §2 ADVISORY report. It never affects `valid` or
 *   any member of `checks`: a receipt with a malformed or inconsistent
 *   attestation still verifies (or fails) on its cryptographic checks alone.
 *   `decision_scope` is always present and states that this function establishes
 *   authenticity, not current admission or atomic replay prevention. Optional
 *   evidence results are present only when their respective inputs are supplied.
 */
export declare function verifyTrustReceipt(receipt: any, opts?: Obj): Obj;
/**
 * Verify a signed Outcome Attestation against the exact, fully verified Trust
 * Receipt whose signed Action Object carries predicted_effects.
 */
export declare function verifyOutcomeBinding(receipt: any, attestation: any, opts?: Obj): Obj;
/** Verify a Trust Receipt against all required signed outcome sources. */
export declare function verifyOutcomeBindingSet(receipt: any, observations: any[], opts?: Obj): Obj;
/**
 * Surface the external agent-identity / delegation evidence (L4) that a
 * decision (L7 PDP) relied on, and OPTIONALLY enforce its freshness.
 *
 * EP does NOT resolve or trust the L4 identity — `agent_binding` is a signed
 * CLAIM (PIP-008). This lets a Policy Decision Point RECORD which upstream
 * evidence backed a human authorization and detect a stale or absent upstream
 * attestation after the fact — the L4->L7 failure mode (a decision enforced
 * correctly against an unconstrained or expired upstream claim). Call it with
 * a context whose signature has ALREADY been verified.
 *
 * @param {object} context  a signature-verified ep.signoff.v1 Authorization Context
 * @param {object} [opts]
 * @param {number} [opts.maxAgeSec]  if set, delegation.observed_at must be within this window (fail-closed)
 * @param {string} [opts.at]  reference time (ISO-8601); defaults to now
 * @returns {{present:boolean, agent_id?:string, delegation?:object|null,
 *   evidence_hash?:string|null, observed_at?:string|null,
 *   fresh:(boolean|null), age_seconds:(number|null), reason:string}}
 */
export declare function evaluateAgentBinding(context: any, opts?: Obj): Obj;
export { resolveOperatorKeys, federatedReceiptTimestampDigest, verifyFederatedReceiptOffline, verifyFederatedReceipt, } from './federation.js';
export { verifyQuorum } from './quorum.js';
export { AEB_CROSSING_RECORD_REQUIRED_ALGORITHMS, AEB_CROSSING_LIFECYCLE_INDEX_V2_DOMAIN, AEB_CROSSING_LIFECYCLE_INDEX_V2_VERSION, AEB_CROSSING_RECORD_VERSION, AEB_CROSSING_RECORD_V2_VERSION, BCR_CROSSING_ADAPTER, BCR_CROSSING_MAPPING_PROFILE, WIMSE_OAUTH_CROSSING_ADAPTER, WIMSE_OAUTH_CROSSING_MAPPING_PROFILE, aebCrossingEvaluationReference, crossingRecordContractDigest, crossingRecordDigest, crossingRecordSignedBytes, crossingRecordV2AdmissionDomainDigest, crossingRecordV2ContractDigest, crossingRecordV2Digest, crossingRecordV2SignedBytes, crossingLifecycleIndexV2AdmissionDomainDigest, crossingLifecycleIndexV2ContractDigest, crossingLifecycleIndexV2Digest, crossingLifecycleIndexV2SignedBytes, issueAebCrossingLifecycleIndexV2, issueAebCrossingRecord, issueAebCrossingRecordV2, mapBcrCrossingAuthority, mapWimseOAuthCrossingAuthority, upgradeAebCrossingRecordV1ToLifecycleIndexV2, verifyAebCrossingLifecycleIndexV2, verifyAebCrossingRecord, verifyAebCrossingRecordV2, } from './aeb-crossing-record.js';
export type { AebCrossingCustodyReference, AebCrossingCustodyReferencePhase, AebCrossingEvaluationBinding, AebCrossingEvaluationProfile, AebCrossingEvaluationReference, AebCrossingLifecycleIndexConversionStatus, AebCrossingLifecycleIndexV2, AebCrossingLifecycleIndexV2Body, AebCrossingLifecycleIndexV2Context, AebCrossingLifecycleIndexV2Draft, AebCrossingLifecycleIndexV2VerifyOptions, AebCrossingLifecycleIndexV2VerifyResult, AebCrossingRecordV1UpgradeOptions, } from './aeb-crossing-record.js';
export { AIC_CROSSING_MAX_STATUS_AGE_SECONDS, AIC_JWT_JKT_BOUND_CROSSING_MAPPING_PROFILE, AIC_JWT_SVID_PROJECTION_VERSION, AIC_JWT_SVID_SOURCE_VERIFICATION_PROFILE, AIC_ADMISSION_DOMAIN_VERSION, AIC_X509_SPKI_BOUND_CROSSING_MAPPING_PROFILE, mapAicJwtJktBoundCrossingAuthority, mapAicX509SpkiBoundCrossingAuthority, issueAicBoundCrossingRecord, projectAicJwtToStrictJwtSvid, } from './aeb-aic-crossing-adapter.js';
//# sourceMappingURL=index.d.ts.map