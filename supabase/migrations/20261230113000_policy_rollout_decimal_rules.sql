-- SPDX-License-Identifier: Apache-2.0
-- Let a policy rollout carry rules and metadata with decimals.
--
-- Signed material holds whole numbers only, so the application puts a number
-- such as 0.85 into the signed action as the string "0.85" (withDecimalStrings()
-- in lib/canonical-json.ts). The activation function compares that action with
-- the stored rules, the metadata and the two rollout states. It now compares it
-- with them in the form that the action has.
--
-- What may be activated stays the same. The function first compares the stored
-- rules and rollouts with the state the approval was given for, values and types
-- as they are, and that comparison does not change. Neither does anything for a
-- rollout without decimals.
--
-- Until this is applied, a rollout with a decimal is refused at activation, as a
-- mismatch. Applying it before the application changes nothing for the version in
-- use.

CREATE OR REPLACE FUNCTION public.policy_rollout_signed_form(p_value JSONB)
RETURNS JSONB
LANGUAGE plpgsql
IMMUTABLE
SET search_path = ''
AS $policy_rollout_signed_form$
BEGIN
  CASE pg_catalog.jsonb_typeof(p_value)
    WHEN 'number' THEN
      IF p_value::NUMERIC = pg_catalog.trunc(p_value::NUMERIC) THEN
        RETURN p_value;
      END IF;
      RETURN pg_catalog.to_jsonb(pg_catalog.trim_scale(p_value::NUMERIC)::TEXT);
    WHEN 'array' THEN
      RETURN COALESCE((
        SELECT pg_catalog.jsonb_agg(public.policy_rollout_signed_form(item.value) ORDER BY item.ordinality)
        FROM pg_catalog.jsonb_array_elements(p_value) WITH ORDINALITY AS item(value, ordinality)
      ), p_value);
    WHEN 'object' THEN
      RETURN COALESCE((
        SELECT pg_catalog.jsonb_object_agg(member.key, public.policy_rollout_signed_form(member.value))
        FROM pg_catalog.jsonb_each(p_value) AS member
      ), p_value);
    ELSE
      RETURN p_value;
  END CASE;
END;
$policy_rollout_signed_form$;

COMMENT ON FUNCTION public.policy_rollout_signed_form(JSONB) IS
  'A JSON value as a signed policy-rollout action carries it: a number that is not whole becomes a decimal string.';

-- Only the activation function, which runs as its owner, needs it.
REVOKE ALL ON FUNCTION public.policy_rollout_signed_form(JSONB)
  FROM PUBLIC, anon, authenticated, service_role;

-- Four comparisons of a function of 850 lines change, so they are changed where
-- they are. Owner, grants and settings stay. If the function is not the one the
-- migrations built, this stops and changes nothing.
DO $compare_in_signed_form$
DECLARE
  v_definition TEXT := pg_catalog.pg_get_functiondef((
    'public.activate_policy_rollout_authorized_state_locked_v1(uuid, uuid, text, integer, text, text, '
    || 'smallint, text, jsonb, text, text, jsonb, jsonb, uuid[], jsonb)'
  )::pg_catalog.regprocedure);
  v_before TEXT;
  v_after TEXT;
BEGIN
  IF pg_catalog.strpos(v_definition, 'policy_rollout_signed_form') > 0 THEN
    RETURN;
  END IF;

  FOR v_before, v_after IN VALUES
    ($$,rollout_policy_rules}' IS DISTINCT FROM v_policy_rules$$,
     $$,rollout_policy_rules}' IS DISTINCT FROM public.policy_rollout_signed_form(v_policy_rules)$$),
    ($$IS DISTINCT FROM COALESCE(p_metadata, '{}'::jsonb)$$,
     $$IS DISTINCT FROM public.policy_rollout_signed_form(COALESCE(p_metadata, '{}'::jsonb))$$),
    ($$,rollout_before_state}' IS DISTINCT FROM p_signed_before_state$$,
     $$,rollout_before_state}' IS DISTINCT FROM public.policy_rollout_signed_form(p_signed_before_state)$$),
    ($$,rollout_after_state}' IS DISTINCT FROM p_signed_after_state$$,
     $$,rollout_after_state}' IS DISTINCT FROM public.policy_rollout_signed_form(p_signed_after_state)$$)
  LOOP
    IF pg_catalog.cardinality(pg_catalog.string_to_array(v_definition, v_before)) <> 2 THEN
      RAISE EXCEPTION 'activate_policy_rollout_authorized_state_locked_v1 is not as declared: %', v_before
        USING ERRCODE = '55000';
    END IF;
    v_definition := pg_catalog.replace(v_definition, v_before, v_after);
  END LOOP;

  EXECUTE v_definition;
END
$compare_in_signed_form$;
