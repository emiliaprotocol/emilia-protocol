// SPDX-License-Identifier: Apache-2.0

import {
  getAgentRecordSigningConfig,
  getCommitSigningConfig,
  isProduction,
  signingKeyIdConflict,
} from './env.js';
import { getEvidenceSigningKeypair } from './guard-evidence-receipt.js';

/**
 * What stops this process from signing with the operator key as configured, or
 * from verifying with every key it was given; null when nothing does. Commits
 * and hosted receipts share the key, its label and this answer. Agent Records
 * share the key, and may have a label of their own.
 *
 * It asks the signer itself, so readiness and signing cannot disagree about the
 * configuration. A revoked label is not a reason: nothing is signed under it, but
 * one revocation must not take every instance out of traffic. The text names
 * variables and labels, never key material, and is for the server log only.
 * Outside production a missing or unusable key never blocks.
 */
export function commitSigningProblem(): string | null {
  if (!isProduction()) return null;
  try {
    const { unusableKeyIds } = getCommitSigningConfig();
    if (unusableKeyIds.length > 0) {
      return `EP_COMMIT_SIGNING_KEYS has entries that are not the base64 of a 32-byte public key: ${unusableKeyIds.join(', ')}`;
    }
    const signer = getEvidenceSigningKeypair();
    if (!signer) return 'EP_COMMIT_SIGNING_KEY is not set';
    const publicKey = Buffer.from(signer.publicKeySpkiB64u, 'base64url').subarray(-32).toString('base64');
    return signingKeyIdConflict(getAgentRecordSigningConfig(), publicKey);
  } catch (error) {
    return error instanceof Error ? error.message : 'commit signing is misconfigured';
  }
}
