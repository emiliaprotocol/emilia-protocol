import { NextResponse, type NextRequest } from 'next/server';
import { canonicalEvaluate } from '@/lib/canonical-evaluator';
import { EP_ERRORS, TrustEvaluationError } from '@/lib/errors';
import { buildTrustDecision } from '@/lib/trust-decision';
import { authenticateRequest } from '@/lib/supabase';
import { isDemoEntity } from '@/lib/demo-entities';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '../../../../lib/logger.js';

const MAX_BODY_BYTES = 256 * 1024;

/**
 * POST /api/trust/install-preflight (experimental — pre-action enforcement)
 *
 * EP-SX: "Should I install this plugin/app/package/extension/MCP server?"
 * Routes through the canonical evaluator — same trust brain as profile and evaluate.
 *
 * Body: { entity_id, policy, context }
 */
export async function POST(request: NextRequest): Promise<Response> {
  try {
    // readEpJson's return shape isn't a native TS annotation yet; cast to its
    // documented ok/error union rather than the loosely-inferred one.
    const parsed = (await readEpJson(request, MAX_BODY_BYTES, {})) as
      | { ok: false; response: Response }
      | { ok: true; value: any };
    if (!parsed.ok) return parsed.response;
    const body = parsed.value;

    if (!body.entity_id) {
      return EP_ERRORS.BAD_REQUEST('entity_id is required');
    }

    // Public demo carve-out (see /api/trust/evaluate): the synthetic demo entity
    // is preflight-checkable without auth so the /demo page works; every other
    // entity requires authentication.
    if (!isDemoEntity(body.entity_id)) {
      const auth = await authenticateRequest(request);
      if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
      if (auth.error) return EP_ERRORS.UNAUTHORIZED();
    }

    const result = await canonicalEvaluate(body.entity_id, {
      context: body.context || null,
      policy: body.policy || 'standard',
      includeSoftwareChecks: true,
      includeDisputes: false,
      includeEstablishment: true,
    });

    if (result.error) {
      return EP_ERRORS.NOT_FOUND('Entity');
    }

    const pr = result.policyResult;
    const swChecks = pr?.softwareChecks || { passed: [], failed: [] };

    // `pass` covers the trust policy and the software checks. Whatever fails denies:
    // callers are told to block on `deny`, so a softer answer would let it through.
    const decision = pr?.pass ? 'allow' : 'deny';

    const reasons = [
      ...(swChecks.passed || []).map(r => `\u2713 ${r}`),
      ...(swChecks.failed || []).map(r => `\u2717 ${r}`),
      ...(pr?.pass ? ['\u2713 trust_policy_passed'] : (pr?.failures || []).map(f => `\u2717 ${f}`)),
    ];

    return NextResponse.json(buildTrustDecision({
      decision,
      entityId: result.entity_id || body.entity_id,
      policyUsed: pr?.policyName || 'standard',
      confidence: result.confidence,
      reasons,
      warnings: pr?.warnings || [],
      contextUsed: typeof result.contextUsed === 'object' ? result.contextUsed : undefined,
      profileSummary: {
        confidence: result.confidence,
        evidence_level: result.effectiveEvidence,
        dispute_rate: result.profile?.behavioral?.dispute_rate ?? 0,
      },
      extensions: {
        entity_type: result.entity_type,
        display_name: result.display_name,
        trust_pass: pr?.trustPass ?? false, // DEPRECATED: the trust policy alone; act on `decision`
        score: result.score,
        effective_evidence: result.effectiveEvidence,
        trust_failures: pr?.failures || [],
        trust_warnings: pr?.warnings || [],
        software_checks: {
          passed: swChecks.passed || [],
          failed: swChecks.failed || [],
        },
        software_meta: {
          publisher_verified: result.softwareMeta?.publisher_verified || false,
          provenance_verified: result.softwareMeta?.provenance_verified || false,
          permission_class: result.softwareMeta?.permission_class || null,
          install_scope: result.softwareMeta?.install_scope || null,
          registry_listed: result.softwareMeta?.registry_listed || false,
        },
        _protocol_version: 'EP/1.1-v2',
      },
    }));
  } catch (err) {
    logger.error('Pre-action enforcement error:', err);
    if (err instanceof TrustEvaluationError) return EP_ERRORS.TRUST_UNAVAILABLE();
    return EP_ERRORS.INTERNAL();
  }
}
