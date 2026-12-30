-- SPDX-License-Identifier: Apache-2.0
-- Repair three Release Lock functions that failed on every call with 42883.
--
-- Two call digest() without its schema. pgcrypto lives in extensions, which is
-- not on their search path. The third compares payees without parentheses. ->
-- and @> have the same precedence, so PostgreSQL reads
--   ((contract->'payees') @> action)->'payees'.
--
-- The rest of each function is as in 20260718083723. Replacing a function keeps
-- its owner and grants.

CREATE OR REPLACE FUNCTION public.release_lock_acceptance_digest(
  p_lock_id TEXT,
  p_version INTEGER,
  p_round TEXT,
  p_action_hash TEXT
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_members TEXT;
BEGIN
  SELECT string_agg(d.role || ':' || d.resolution_digest, '|' ORDER BY d.role)
  INTO v_members
  FROM public.release_lock_decisions d
  LEFT JOIN public.release_lock_decision_invalidations i
    ON i.decision_id = d.decision_id
  WHERE d.lock_id = p_lock_id
    AND d.version = p_version
    AND d.round = p_round
    AND d.action_hash = p_action_hash
    AND i.decision_id IS NULL;
  IF v_members IS NULL OR (
    SELECT count(*)
    FROM public.release_lock_decisions d
    LEFT JOIN public.release_lock_decision_invalidations i
      ON i.decision_id = d.decision_id
    WHERE d.lock_id = p_lock_id
      AND d.version = p_version
      AND d.round = p_round
      AND d.action_hash = p_action_hash
      AND i.decision_id IS NULL
  ) <> 2 THEN
    RAISE EXCEPTION 'RL_APPROVAL_LIMIT' USING ERRCODE = 'P0001';
  END IF;
  RETURN 'sha256:' || encode(extensions.digest(
    convert_to(
      'EP-RELEASE-LOCK-ROUND-ACCEPTANCE-v1' || chr(31)
        || p_lock_id || chr(31)
        || p_version::TEXT || chr(31)
        || p_round || chr(31)
        || p_action_hash || chr(31)
        || v_members,
      'UTF8'
    ),
    'sha256'
  ), 'hex');
END;
$$;

CREATE OR REPLACE FUNCTION public.release_lock_activate_invitations(
  p_lock_id TEXT,
  p_organization_id TEXT,
  p_invitation_ids JSONB,
  p_delivery_receipts JSONB
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_lock public.release_locks%ROWTYPE;
  v_delivery JSONB;
  v_invitation public.release_lock_invitations%ROWTYPE;
  v_contact public.release_lock_contact_bindings%ROWTYPE;
  v_invitation_id UUID;
  v_delivery_digest TEXT;
  v_index INTEGER;
BEGIN
  IF p_lock_id !~ '^rlk_[a-f0-9]{32}$'
     OR jsonb_typeof(p_invitation_ids) IS DISTINCT FROM 'array'
     OR jsonb_array_length(p_invitation_ids) <> 2
     OR jsonb_typeof(p_delivery_receipts) IS DISTINCT FROM 'array'
     OR jsonb_array_length(p_delivery_receipts) <> 2
  THEN
    RAISE EXCEPTION 'RL_ARGUMENT_INVALID' USING ERRCODE = 'P0001';
  END IF;
  SELECT *
  INTO v_lock
  FROM public.release_locks
  WHERE lock_id = p_lock_id
  FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'RL_LOCK_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_lock.organization_id IS DISTINCT FROM p_organization_id THEN
    RAISE EXCEPTION 'RL_ORGANIZATION_MISMATCH' USING ERRCODE = 'P0002';
  END IF;
  IF v_lock.max_expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'RL_LOCK_EXPIRED' USING ERRCODE = 'P0002';
  END IF;
  IF (
    SELECT count(DISTINCT value #>> '{}')
    FROM jsonb_array_elements(p_invitation_ids)
  ) <> 2 THEN
    RAISE EXCEPTION 'RL_ARGUMENT_INVALID' USING ERRCODE = 'P0001';
  END IF;

  FOR v_index IN 0..1
  LOOP
    BEGIN
      v_invitation_id := (p_invitation_ids->>v_index)::UUID;
    EXCEPTION WHEN OTHERS THEN
      RAISE EXCEPTION 'RL_ARGUMENT_INVALID' USING ERRCODE = 'P0001';
    END;
    v_delivery := p_delivery_receipts->v_index;
    IF jsonb_typeof(v_delivery) IS DISTINCT FROM 'object'
       OR v_delivery->>'role' NOT IN ('contractor', 'customer')
       OR v_delivery->>'channel' NOT IN ('email', 'sms')
       OR length(COALESCE(v_delivery->>'provider', '')) = 0
       OR length(COALESCE(v_delivery->>'reference', '')) = 0
       OR v_delivery->>'delivered' IS DISTINCT FROM 'true'
    THEN
      RAISE EXCEPTION 'RL_ARGUMENT_INVALID' USING ERRCODE = 'P0001';
    END IF;
    SELECT *
    INTO v_invitation
    FROM public.release_lock_invitations
    WHERE invitation_id = v_invitation_id
      AND lock_id = p_lock_id
    FOR UPDATE;
    IF NOT FOUND
       OR v_invitation.activated_at IS NOT NULL
       OR v_invitation.revoked_at IS NOT NULL
       OR v_invitation.exchanged_at IS NOT NULL
       OR v_invitation.expires_at <= clock_timestamp()
    THEN
      RAISE EXCEPTION 'RL_INVITATION_INACTIVE' USING ERRCODE = 'P0002';
    END IF;
    SELECT *
    INTO STRICT v_contact
    FROM public.release_lock_contact_bindings
    WHERE contact_binding_id = v_invitation.contact_binding_id;
    IF v_delivery->>'role' IS DISTINCT FROM v_invitation.role
       OR v_delivery->>'channel' IS DISTINCT FROM v_contact.channel
    THEN
      RAISE EXCEPTION 'RL_INVITATION_SCOPE' USING ERRCODE = 'P0002';
    END IF;
    v_delivery_digest := 'sha256:' || encode(extensions.digest(
      convert_to(
        'EP-RELEASE-LOCK-INVITATION-DELIVERY-v1' || chr(31)
          || p_lock_id || chr(31)
          || v_invitation.invitation_id::TEXT || chr(31)
          || v_invitation.role || chr(31)
          || (v_delivery->>'channel') || chr(31)
          || (v_delivery->>'provider') || chr(31)
          || (v_delivery->>'reference'),
        'UTF8'
      ),
      'sha256'
    ), 'hex');
    UPDATE public.release_lock_invitations
    SET activated_at = clock_timestamp(),
        delivery_reference = (v_delivery->>'provider') || ':' || (v_delivery->>'reference'),
        delivery_receipt_digest = v_delivery_digest
    WHERE invitation_id = v_invitation.invitation_id
      AND activated_at IS NULL
      AND revoked_at IS NULL
      AND exchanged_at IS NULL;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'RL_INVITATION_INACTIVE' USING ERRCODE = 'P0002';
    END IF;
  END LOOP;

  IF (
    SELECT count(*)
    FROM public.release_lock_invitations
    WHERE lock_id = p_lock_id
      AND activated_at IS NOT NULL
      AND revoked_at IS NULL
      AND exchanged_at IS NULL
  ) <> 2 THEN
    RAISE EXCEPTION 'RL_INVITATION_INACTIVE' USING ERRCODE = 'P0002';
  END IF;
  RETURN jsonb_build_object(
    'lock_id', p_lock_id,
    'version', v_lock.current_version,
    'round', 'CO_ACCEPTED',
    'status', v_lock.status,
    'invitation_state', 'active',
    'activated_count', 2
  );
EXCEPTION
  WHEN invalid_text_representation OR check_violation OR foreign_key_violation THEN
    RAISE EXCEPTION 'RL_ARGUMENT_INVALID' USING ERRCODE = 'P0001';
END;
$$;

CREATE OR REPLACE FUNCTION public.release_lock_claim_effect_binding(
  p_effect_reference TEXT,
  p_transaction_id TEXT,
  p_milestone_id TEXT,
  p_effect_contract JSONB,
  p_effect_contract_digest TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_effect public.release_lock_effects%ROWTYPE;
  v_lock public.release_locks%ROWTYPE;
  v_draw public.release_lock_draw_actions%ROWTYPE;
BEGIN
  IF jsonb_typeof(p_effect_contract) IS DISTINCT FROM 'object'
     OR p_effect_contract_digest !~ '^sha256:[0-9a-f]{64}$'
     OR p_effect_contract->>'@version'
       IS DISTINCT FROM 'EP-RELEASE-LOCK-EFFECT-CONTRACT-v1'
  THEN
    RETURN jsonb_build_object('claimed', false);
  END IF;
  SELECT *
  INTO v_effect
  FROM public.release_lock_effects
  WHERE effect_reference = p_effect_reference
  FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('claimed', false);
  END IF;
  IF v_effect.transaction_id IS DISTINCT FROM p_transaction_id
     OR v_effect.milestone_id IS DISTINCT FROM p_milestone_id
     OR v_effect.instruction IS DISTINCT FROM 'release_milestone'
  THEN
    RETURN jsonb_build_object('claimed', false);
  END IF;
  SELECT *
  INTO STRICT v_draw
  FROM public.release_lock_draw_actions
  WHERE lock_id = v_effect.lock_id
    AND version = v_effect.version;
  IF p_effect_contract->>'effect_reference' IS DISTINCT FROM v_effect.effect_reference
     OR p_effect_contract->>'transaction_id' IS DISTINCT FROM v_effect.transaction_id
     OR p_effect_contract->>'milestone_id' IS DISTINCT FROM v_effect.milestone_id
     OR p_effect_contract->>'draw_action_hash' IS DISTINCT FROM v_effect.draw_action_hash
     OR p_effect_contract->>'draw_acceptance_digest'
       IS DISTINCT FROM v_effect.draw_acceptance_digest
     OR p_effect_contract->>'amount' IS DISTINCT FROM v_draw.draw_action->>'amount'
     OR p_effect_contract->>'currency' IS DISTINCT FROM v_draw.draw_action->>'currency'
     OR jsonb_typeof(p_effect_contract->'payees') IS DISTINCT FROM 'array'
     OR jsonb_array_length(p_effect_contract->'payees')
       IS DISTINCT FROM jsonb_array_length(v_draw.draw_action->'payees')
     OR NOT ((p_effect_contract->'payees') @> (v_draw.draw_action->'payees'))
     OR NOT ((p_effect_contract->'payees') <@ (v_draw.draw_action->'payees'))
     OR p_effect_contract#>'{evidence,completion}'
       IS DISTINCT FROM v_draw.draw_action->'completion_evidence'
     OR p_effect_contract#>'{evidence,lien_waivers}'
       IS DISTINCT FROM v_draw.draw_action->'lien_waivers'
     OR p_effect_contract#>'{evidence,draw_documents}'
       IS DISTINCT FROM v_draw.draw_action->'draw_documents'
     OR (
       v_effect.effect_contract IS NOT NULL
       AND (
         v_effect.effect_contract IS DISTINCT FROM p_effect_contract
         OR v_effect.effect_contract_digest IS DISTINCT FROM p_effect_contract_digest
       )
     )
  THEN
    RETURN jsonb_build_object('claimed', false);
  END IF;
  SELECT *
  INTO v_lock
  FROM public.release_locks
  WHERE lock_id = v_effect.lock_id
  FOR UPDATE;
  IF NOT FOUND
     OR v_lock.current_version IS DISTINCT FROM v_effect.version
     OR v_lock.status IS DISTINCT FROM 'effect_reserved'
     OR v_effect.status IS DISTINCT FROM 'reserved'
     OR v_effect.claimed_at IS NOT NULL
     OR v_effect.claim_attempts >= 3
     OR v_effect.reservation_expires_at <= clock_timestamp()
  THEN
    RETURN jsonb_build_object('claimed', false);
  END IF;
  UPDATE public.release_lock_effects
  SET status = 'claimed',
      claimed_at = clock_timestamp(),
      claim_attempts = claim_attempts + 1,
      effect_contract = COALESCE(effect_contract, p_effect_contract),
      effect_contract_digest = COALESCE(effect_contract_digest, p_effect_contract_digest),
      retryable = false
  WHERE effect_id = v_effect.effect_id
    AND status = 'reserved'
    AND claimed_at IS NULL;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('claimed', false);
  END IF;
  UPDATE public.release_locks
  SET status = 'effect_claimed',
      updated_at = clock_timestamp()
  WHERE lock_id = v_effect.lock_id
    AND status = 'effect_reserved';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'RL_EFFECT_ALREADY_CLAIMED' USING ERRCODE = 'P0002';
  END IF;
  RETURN jsonb_build_object(
    'claimed', true,
    'effect_reference', v_effect.effect_reference,
    'effect_contract_digest', p_effect_contract_digest
  );
END;
$$;
