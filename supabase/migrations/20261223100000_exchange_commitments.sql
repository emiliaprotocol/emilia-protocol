-- SPDX-License-Identifier: Apache-2.0
-- A request that a company signed itself, with the key in its own DNS. The
-- company needs no account here, so the row has no account, no agent we know and
-- no address of a person. It has the key instead.
--
-- It shares the job numbers with everything else: the index exchange_jobs_once
-- holds for one company and one number, whichever way the request came.

ALTER TABLE public.exchange_jobs ALTER COLUMN organization_id DROP NOT NULL;
ALTER TABLE public.exchange_jobs ALTER COLUMN authority_id DROP NOT NULL;
ALTER TABLE public.exchange_jobs ALTER COLUMN agent DROP NOT NULL;
ALTER TABLE public.exchange_jobs ALTER COLUMN person_email DROP NOT NULL;
ALTER TABLE public.exchange_jobs ADD COLUMN IF NOT EXISTS company_key TEXT;
-- What the company's domain said about that key when the request was accepted.
ALTER TABLE public.exchange_jobs ADD COLUMN IF NOT EXISTS key_lines JSONB;
ALTER TABLE public.exchange_jobs DROP CONSTRAINT IF EXISTS exchange_jobs_signer_known;
ALTER TABLE public.exchange_jobs ADD CONSTRAINT exchange_jobs_signer_known CHECK (CASE WHEN company_key IS NULL
  THEN organization_id IS NOT NULL AND authority_id IS NOT NULL AND agent IS NOT NULL AND person_email IS NOT NULL AND key_lines IS NULL
  ELSE organization_id IS NULL AND authority_id IS NULL AND person_email IS NULL AND receiver_id IS NULL AND key_lines IS NOT NULL AND jsonb_array_length(key_lines) > 0 END);
CREATE UNIQUE INDEX IF NOT EXISTS exchange_jobs_commitment ON public.exchange_jobs (instruction_hash) WHERE company_key IS NOT NULL;

-- As before, with two differences. A number that was accepted with a company's
-- own key is free once the company released it: the key may have been stolen, and
-- then nobody at that company knew of it. And a row with no receiving account
-- does not come before the asking company's own.
CREATE OR REPLACE FUNCTION public.exchange_job_taken(p_receiver_id TEXT, p_sender_domain TEXT, p_action_type TEXT, p_job TEXT, p_instruction_hash TEXT, p_signed_at TIMESTAMPTZ)
RETURNS JSONB LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_job public.exchange_jobs%ROWTYPE;
  -- A company can open more than one account, so it is known by its domain here.
  v_receiver TEXT := (SELECT domain FROM public.company_accounts WHERE organization_id = p_receiver_id);
BEGIN
  -- A number that is given back, by either company, starts afresh. Every
  -- instruction signed before that has ended, wherever it is. Otherwise an old one
  -- could be used beside whatever the sending company did instead. Signing times
  -- are in whole seconds.
  IF EXISTS (SELECT 1 FROM public.exchange_jobs
    WHERE sender_domain = p_sender_domain AND work = public.exchange_work(p_action_type) AND job_key = pg_catalog.upper(p_job)
      AND (released_at IS NOT NULL OR state = 'not_done')
      AND (instruction_hash = p_instruction_hash OR pg_catalog.date_trunc('second', GREATEST(released_at, CASE state WHEN 'not_done' THEN reported_at END)) > p_signed_at)) THEN
    RETURN pg_catalog.jsonb_build_object('withdrawn', TRUE);
  END IF;
  SELECT * INTO v_job FROM public.exchange_jobs
   WHERE sender_domain = p_sender_domain AND work = public.exchange_work(p_action_type) AND job_key = pg_catalog.upper(p_job)
     AND ((state <> 'not_done' AND released_at IS NULL)
       -- Done is done, also when the answer came after the number was freed.
       OR (state = 'done' AND company_key IS NULL)
       -- This company may have done it before the number was freed. It has to
       -- look, and say so, before it can take the job again.
       OR (receiver_domain = v_receiver AND state IN ('open', 'unknown')))
   ORDER BY (receiver_id IS NOT DISTINCT FROM p_receiver_id) DESC, (released_at IS NULL) DESC, cleared_at DESC LIMIT 1;
  IF NOT FOUND THEN RETURN NULL; END IF;
  -- Another company learns only that the job is taken.
  RETURN pg_catalog.jsonb_build_object('taken', TRUE) || CASE WHEN v_job.receiver_id = p_receiver_id THEN pg_catalog.jsonb_build_object(
    'clearing_id', v_job.clearing_id, 'state', v_job.state, 'cleared_at', v_job.cleared_at, 'reference', v_job.reference,
    'same_instruction', v_job.instruction_hash = p_instruction_hash) ELSE '{}'::JSONB END;
END;
$function$;

-- Acceptances of this number by this same company that the other one has freed
-- since. It may have done the work already, so it has to hear of it before it
-- takes the number again. Null when there are none.
CREATE OR REPLACE FUNCTION public.exchange_freed_before(p_sender_domain TEXT, p_receiver_domain TEXT, p_action_type TEXT, p_job TEXT)
RETURNS JSONB LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('confirmation', clearing_id, 'accepted_at', reported_at, 'freed_at', released_at) ORDER BY reported_at DESC)
    FROM public.exchange_jobs
   WHERE sender_domain = p_sender_domain AND receiver_domain = p_receiver_domain AND work = public.exchange_work(p_action_type) AND job_key = pg_catalog.upper(p_job)
     AND company_key IS NOT NULL AND released_at IS NOT NULL;
$function$;
REVOKE ALL ON FUNCTION public.exchange_freed_before(TEXT, TEXT, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.exchange_freed_before(TEXT, TEXT, TEXT, TEXT) TO service_role;

-- The company frees a number that somebody accepted with a key which is no longer
-- in its domain. The caller has just looked there. False when there is none. Not
-- with an account opened today: whoever has the domain for a moment could open one.
CREATE OR REPLACE FUNCTION public.release_exchange_commitment(p_organization_id TEXT, p_action_type TEXT, p_job TEXT, p_shown_keys JSONB)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_job public.exchange_jobs%ROWTYPE;
BEGIN
  IF p_shown_keys IS NULL THEN RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001'; END IF;
  SELECT held.* INTO v_job FROM public.exchange_jobs AS held
    JOIN public.company_accounts AS account ON account.domain = held.sender_domain
   WHERE account.organization_id = p_organization_id AND held.work = public.exchange_work(p_action_type) AND held.job_key = pg_catalog.upper(p_job)
     AND held.company_key IS NOT NULL AND held.released_at IS NULL
     FOR UPDATE OF held;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  IF p_shown_keys ? v_job.company_key THEN RAISE EXCEPTION 'key_still_shown' USING ERRCODE = 'P0001'; END IF;
  IF (SELECT verified_at FROM public.company_accounts WHERE organization_id = p_organization_id) > pg_catalog.clock_timestamp() - INTERVAL '1 day' THEN
    RAISE EXCEPTION 'account_too_new' USING ERRCODE = 'P0001';
  END IF;
  UPDATE public.exchange_jobs SET released_at = pg_catalog.clock_timestamp() WHERE clearing_id = v_job.clearing_id;
  PERFORM public.company_audit('exchange.commitment.released', p_organization_id, 'job', v_job.clearing_id::TEXT, '{}'::JSONB);
  RETURN TRUE;
END;
$function$;
REVOKE ALL ON FUNCTION public.release_exchange_commitment(TEXT, TEXT, TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.release_exchange_commitment(TEXT, TEXT, TEXT, JSONB) TO service_role;

-- The caller has checked the signature against the key in the company's DNS.
-- Asking again with the same request finds the same acceptance.
CREATE OR REPLACE FUNCTION public.accept_exchange_commitment(
  p_sender_domain TEXT, p_receiver_domain TEXT, p_company_key TEXT, p_key_lines JSONB, p_action_type TEXT, p_job TEXT, p_fields JSONB, p_total JSONB, p_details JSONB,
  p_details_hash TEXT, p_commitment TEXT, p_commitment_hash TEXT, p_signed_at TIMESTAMPTZ, p_held_until TIMESTAMPTZ,
  p_person TEXT, p_agent TEXT, p_seen_at TIMESTAMPTZ, p_name TEXT, p_reference TEXT
) RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_clearing_id UUID;
BEGIN
  IF p_company_key IS NULL OR p_name IS NULL OR pg_catalog.length(p_name) NOT BETWEEN 1 AND 200 OR pg_catalog.length(p_reference) > 200 THEN
    RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001';
  END IF;
  -- Freed once, a key takes nothing more, even while some of DNS still shows it.
  IF p_held_until > pg_catalog.clock_timestamp()
    AND NOT EXISTS (SELECT 1 FROM public.exchange_jobs AS freed WHERE freed.sender_domain = p_sender_domain AND freed.company_key = p_company_key AND freed.released_at IS NOT NULL)
    AND public.exchange_job_taken(NULL, p_sender_domain, p_action_type, p_job, p_commitment_hash, p_signed_at) IS NULL
    -- This same company cleared the number another way and never said what happened. It may have done it.
    AND NOT EXISTS (SELECT 1 FROM public.exchange_jobs AS held WHERE held.sender_domain = p_sender_domain AND held.work = public.exchange_work(p_action_type)
      AND held.job_key = pg_catalog.upper(p_job) AND held.receiver_domain = p_receiver_domain AND held.state IN ('open', 'unknown'))
  THEN
    INSERT INTO public.exchange_jobs (sender_domain, receiver_domain, company_key, key_lines, agent, person_name, action_type, job, fields, total, details, details_hash,
      instruction, instruction_hash, confirmed_at, state, reference, reported_at, accepted_by)
    VALUES (p_sender_domain, p_receiver_domain, p_company_key, p_key_lines, p_agent, p_person, p_action_type, p_job, p_fields, p_total, p_details, p_details_hash,
      p_commitment, p_commitment_hash, p_seen_at, 'done', p_reference, pg_catalog.clock_timestamp(), p_name)
    ON CONFLICT DO NOTHING
    RETURNING clearing_id INTO v_clearing_id;
    IF FOUND THEN
      INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, before_state, after_state)
      VALUES ('exchange.commitment.accepted', 'signed-request', 'system', 'job', v_clearing_id::TEXT, 'accepted', NULL,
        pg_catalog.jsonb_build_object('from', p_sender_domain, 'to', p_receiver_domain, 'job', p_job, 'commitment_hash', p_commitment_hash, 'company_key', p_company_key));
      RETURN pg_catalog.jsonb_build_object('clearing_id', v_clearing_id);
    END IF;
  END IF;
  SELECT clearing_id INTO v_clearing_id FROM public.exchange_jobs WHERE instruction_hash = p_commitment_hash AND company_key IS NOT NULL;
  IF FOUND THEN RETURN pg_catalog.jsonb_build_object('clearing_id', v_clearing_id, 'before', TRUE); END IF;
  IF p_held_until <= pg_catalog.clock_timestamp() THEN RAISE EXCEPTION 'order_not_open' USING ERRCODE = 'P0001'; END IF;
  RETURN pg_catalog.jsonb_build_object('taken', TRUE);
END;
$function$;

REVOKE ALL ON FUNCTION public.accept_exchange_commitment(TEXT, TEXT, TEXT, JSONB, TEXT, TEXT, JSONB, JSONB, JSONB, TEXT, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, TIMESTAMPTZ, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.accept_exchange_commitment(TEXT, TEXT, TEXT, JSONB, TEXT, TEXT, JSONB, JSONB, JSONB, TEXT, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT, TIMESTAMPTZ, TEXT, TEXT) TO service_role;
