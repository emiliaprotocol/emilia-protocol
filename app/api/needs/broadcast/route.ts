import { NextRequest, NextResponse } from 'next/server';
import { authenticateRequest } from '@/lib/supabase';
import { authEntityDbId } from '@/lib/auth-projections.js';
import { getGuardedClient } from '@/lib/write-guard';
import { canonicalEvaluate, type CanonicalEvaluateResult } from '@/lib/canonical-evaluator';
import crypto from 'crypto';
import { EP_ERRORS, epProblem } from '@/lib/errors';
import { generateEmbedding } from '@/lib/providers/embeddings';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '../../../../lib/logger.js';
import { strictJsonGate } from '@/lib/strict-json.js';

const MAX_BODY_BYTES = 256 * 1024;

/**
 * POST /api/needs/broadcast
 *
 * Broadcast a need to the EMILIA network.
 * Agents declare what capability they need, and the network
 * matches them with entities that have the right skills + trust profile.
 *
 * Auth: Bearer ep_live_...
 *
 * Body: {
 *   capability_needed: "price_comparison",
 *   context: { "task_type": "purchase", "category": "electronics", "geo": "US-CA" },
 *   input_data: { product_id: "...", max_results: 5 },
 *   budget_cents: 50,
 *   deadline_ms: 30000,
 *   min_emilia_score: 70,
 *   trust_policy: "standard",
 * }
 */
export async function POST(request: NextRequest): Promise<NextResponse> {
  try {
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) {
      return epProblem(401, 'unauthorized', auth.error);
    }
    const callerDbId = authEntityDbId(auth);

    const parsed = await readEpJson(request, MAX_BODY_BYTES, {});
    if (!parsed.ok) return parsed.response;
    const body = parsed.value;
    const supabase = getGuardedClient();

    if (!body.capability_needed) {
      return epProblem(400, 'missing_capability', 'capability_needed is required');
    }

    // Generate embedding for semantic matching (optional — skipped if no provider configured)
    // Serialize context for embedding — avoid [object Object] coercion
    const contextText = body.context
      ? (typeof body.context === 'object'
        ? Object.entries(body.context).map(([k, v]) => `${k}: ${v}`).join(', ')
        : String(body.context))
      : null;

    const embeddingText = [
      body.capability_needed,
      contextText,
    ].filter(Boolean).join('. ');

    const embedding = await generateEmbedding(embeddingText);

    // Validate context — must be a structured object, not a freeform string
    let needContext = null;
    if (body.context) {
      if (typeof body.context === 'object' && body.context !== null) {
        needContext = body.context;
      } else if (typeof body.context === 'string') {
        // Attempt to parse JSON string; reject freeform text
        try {
          if (Buffer.byteLength(body.context, 'utf8') > 64 * 1024 || !strictJsonGate(body.context).ok) {
            throw new Error('strict JSON required');
          }
          const parsed = JSON.parse(body.context);
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) needContext = parsed;
          else throw new Error('context must be an object');
        } catch {
          return epProblem(400, 'invalid_context', 'context must be a structured object (e.g. { "category": "electronics", "geo": "US-CA" }), not freeform text.');
        }
      }
    }

    const needId = `ep_need_${crypto.randomBytes(16).toString('hex')}`;

    const { data: need, error: insertError } = await supabase
      .from('needs')
      .insert({
        need_id: needId,
        from_entity_id: callerDbId,
        capability_needed: body.capability_needed,
        context: needContext,
        input_data: body.input_data || null,
        budget_cents: body.budget_cents || null,
        deadline_ms: body.deadline_ms || null,
        min_emilia_score: body.min_emilia_score || 0,
        trust_policy: body.trust_policy || null,
        need_embedding: embedding,
        expires_at: body.expires_at || null, // trigger will default to 24h
      })
      .select()
      .single();

    if (insertError) {
      logger.error('Need broadcast error:', insertError);
      return epProblem(500, 'broadcast_failed', 'Failed to broadcast need');
    }

    // Find suggested entities
    let matches: any[] = [];
    if (embedding) {
      const { data: candidates } = await supabase.rpc('match_entities_to_need', {
        query_embedding: embedding,
        min_score: body.min_emilia_score || 0,
        match_limit: 20, // Fetch extra for post-filtering
        exclude_entity: callerDbId,
      });
      matches = candidates || [];
    }

    // If need has a trust_policy, evaluate each candidate and filter
    const needPolicy = need.trust_policy;
    let suggestions;

    if (needPolicy && matches.length > 0) {
      // Evaluate each candidate against the canonical trust evaluator — same trust brain as trust/profile and needs/claim
      const evaluated = await Promise.all(matches.map(async (m) => {
        let evaluation: CanonicalEvaluateResult = {};
        let failures: string[];
        try {
          evaluation = await canonicalEvaluate(m.entity_id, {
            context: needContext,
            policy: needPolicy,
            includeDisputes: false,
            includeEstablishment: true,
          });
          failures = evaluation.policyResult?.failures || [];
        } catch (err) {
          // The need is stored by now, so an error here would invite a retry
          // that stores it twice. A candidate nobody could check is not allowed.
          logger.error('Need broadcast: candidate could not be evaluated:', err);
          failures = ['trust_evaluation_unavailable'];
        }

        const decision = evaluation.policyResult?.pass ? 'allow' : 'deny';
        return {
          entity_id: m.entity_id,
          display_name: m.display_name,
          match_score: m.match_score,
          decision,
          trust_pass: decision === 'allow', // DEPRECATED: derived from decision for backward compat
          confidence: evaluation.confidence || 'pending',
          effective_evidence: evaluation.effectiveEvidence || 0,
          context_used: evaluation.contextUsed || (needContext ? needContext : 'global'),
          reasons: failures,
          failures,
          warnings: evaluation.policyResult?.warnings || [],
        };
      }));

      // Decision-allowed entities first, then by match relevance
      suggestions = evaluated
        .sort((a, b) => {
          if (a.decision !== b.decision) return a.decision === 'allow' ? -1 : 1;
          return (b.match_score || 0) - (a.match_score || 0);
        })
        .slice(0, 10);
    } else {
      // Fallback: ranked by match relevance (no reputation score exposed).
      suggestions = matches.slice(0, 10).map(m => ({
        entity_id: m.entity_id,
        display_name: m.display_name,
        match_score: m.match_score,
      }));
    }

    return NextResponse.json({
      need: {
        need_id: need.need_id,
        capability_needed: need.capability_needed,
        status: need.status,
        min_emilia_score: need.min_emilia_score,
        trust_policy: need.trust_policy || null,
        expires_at: need.expires_at,
        created_at: need.created_at,
      },
      suggested_entities: suggestions,
      _suggestion_mode: needPolicy ? 'policy_evaluated' : 'legacy_compat',
    }, { status: 201 });
  } catch (err) {
    logger.error('Need broadcast error:', err);
    return epProblem(500, 'internal_error', 'Internal server error');
  }
}
