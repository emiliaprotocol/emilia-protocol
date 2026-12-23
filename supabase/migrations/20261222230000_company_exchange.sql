-- SPDX-License-Identifier: Apache-2.0
-- Storage for the exchange: what a company accepts from other companies' agents,
-- the agents a company sends out, a person's approval of one exact instruction,
-- and the jobs already cleared.
--
-- One job is done once. The rule that holds that is the index
-- exchange_jobs_once: for one company, one kind of work and one job number,
-- there is at most one row that has not been given back. It does not matter
-- which agent asks, or which company it asks. exchange_job_taken adds what an
-- index cannot say about numbers that were given back.
--
-- The application role can read these tables and nothing more, as for the
-- company_* tables.

CREATE TABLE IF NOT EXISTS public.exchange_terms (
  organization_id TEXT NOT NULL REFERENCES public.company_accounts (organization_id),
  action_type TEXT NOT NULL,
  fields JSONB NOT NULL CHECK (jsonb_typeof(fields) = 'object'),
  person_rule JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, action_type)
);

CREATE TABLE IF NOT EXISTS public.exchange_agents (
  authority_id UUID PRIMARY KEY REFERENCES public.authorities (authority_id),
  organization_id TEXT NOT NULL REFERENCES public.company_accounts (organization_id),
  -- The agent keeps the private half. We never see it.
  public_jwk JSONB NOT NULL CHECK (NOT public_jwk ?| ARRAY['d', 'p', 'q', 'dp', 'dq', 'qi', 'k']),
  person_rule JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_exchange_agents_organization ON public.exchange_agents (organization_id);

CREATE TABLE IF NOT EXISTS public.company_passkey_invites (
  token_hash TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  directory_user_id TEXT NOT NULL,
  challenge TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  FOREIGN KEY (organization_id, subject_ref) REFERENCES public.company_people (organization_id, subject_ref)
);

CREATE TABLE IF NOT EXISTS public.company_passkeys (
  credential_id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  -- The passkey belongs to this person, not to whoever has the address later.
  directory_user_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  counter BIGINT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  ended_at TIMESTAMPTZ,
  FOREIGN KEY (organization_id, subject_ref) REFERENCES public.company_people (organization_id, subject_ref)
);
CREATE UNIQUE INDEX IF NOT EXISTS company_passkeys_one_each ON public.company_passkeys (organization_id, subject_ref) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS public.exchange_approvals (
  approval_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id TEXT NOT NULL REFERENCES public.company_accounts (organization_id),
  authority_id UUID NOT NULL REFERENCES public.exchange_agents (authority_id),
  subject_ref TEXT NOT NULL,
  instruction_hash TEXT NOT NULL UNIQUE,
  instruction TEXT NOT NULL,
  -- The receiving company's names for the details, as the agent signed for them
  -- and as the person is shown them.
  fields JSONB NOT NULL,
  -- Two random challenges. Which one the person signs is the answer.
  yes_challenge TEXT NOT NULL,
  no_challenge TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  decision TEXT CHECK (decision IN ('yes', 'no')),
  decided_at TIMESTAMPTZ,
  credential_id TEXT REFERENCES public.company_passkeys (credential_id),
  assertion JSONB,
  CHECK ((decision IS NULL) = (decided_at IS NULL) AND (decision IS NULL) = (assertion IS NULL) AND (decision IS NULL) = (credential_id IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_exchange_approvals_organization ON public.exchange_approvals (organization_id);

-- Accepting a quote and placing an order both buy the same thing, so they share
-- their job numbers. Everything else has its own.
CREATE OR REPLACE FUNCTION public.exchange_work(p_action_type TEXT)
RETURNS TEXT LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
  SELECT CASE p_action_type WHEN 'quote.accept' THEN 'order.place' ELSE p_action_type END;
$function$;

CREATE TABLE IF NOT EXISTS public.exchange_jobs (
  clearing_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id TEXT NOT NULL REFERENCES public.company_accounts (organization_id),
  -- Counted by domain, because one company can have opened two accounts.
  sender_domain TEXT NOT NULL,
  receiver_id TEXT NOT NULL REFERENCES public.company_accounts (organization_id),
  receiver_domain TEXT NOT NULL,
  authority_id UUID NOT NULL REFERENCES public.exchange_agents (authority_id),
  agent TEXT NOT NULL,
  person_name TEXT NOT NULL,
  person_email TEXT NOT NULL,
  action_type TEXT NOT NULL,
  work TEXT NOT NULL GENERATED ALWAYS AS (public.exchange_work(action_type)) STORED,
  job TEXT NOT NULL,
  job_key TEXT NOT NULL GENERATED ALWAYS AS (upper(job)) STORED,
  fields JSONB NOT NULL,
  total JSONB,
  details JSONB NOT NULL,
  details_hash TEXT NOT NULL,
  instruction TEXT NOT NULL,
  instruction_hash TEXT NOT NULL,
  approved_at TIMESTAMPTZ,
  confirmed_at TIMESTAMPTZ NOT NULL,
  cleared_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- What the receiving company says happened.
  state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'done', 'not_done', 'unknown')),
  reference TEXT CHECK (length(reference) <= 200),
  reported_at TIMESTAMPTZ,
  -- When the sending company gave up on an answer and freed the job number.
  released_at TIMESTAMPTZ,
  CHECK ((state = 'open') = (reported_at IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS exchange_jobs_once ON public.exchange_jobs (sender_domain, work, job_key)
  WHERE state <> 'not_done' AND released_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_exchange_jobs_details ON public.exchange_jobs (sender_domain, work, details_hash);
CREATE INDEX IF NOT EXISTS idx_exchange_jobs_number ON public.exchange_jobs (sender_domain, work, job_key);
CREATE INDEX IF NOT EXISTS idx_exchange_jobs_organization ON public.exchange_jobs (organization_id);
CREATE INDEX IF NOT EXISTS idx_exchange_jobs_receiver ON public.exchange_jobs (receiver_id);

ALTER TABLE public.exchange_terms ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.exchange_terms;
CREATE POLICY service_role_read ON public.exchange_terms FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.exchange_terms FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.exchange_terms TO service_role;

ALTER TABLE public.exchange_agents ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.exchange_agents;
CREATE POLICY service_role_read ON public.exchange_agents FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.exchange_agents FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.exchange_agents TO service_role;

ALTER TABLE public.company_passkey_invites ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.company_passkey_invites;
CREATE POLICY service_role_read ON public.company_passkey_invites FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.company_passkey_invites FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.company_passkey_invites TO service_role;

ALTER TABLE public.company_passkeys ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.company_passkeys;
CREATE POLICY service_role_read ON public.company_passkeys FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.company_passkeys FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.company_passkeys TO service_role;

ALTER TABLE public.exchange_approvals ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.exchange_approvals;
CREATE POLICY service_role_read ON public.exchange_approvals FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.exchange_approvals FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.exchange_approvals TO service_role;

ALTER TABLE public.exchange_jobs ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.exchange_jobs;
CREATE POLICY service_role_read ON public.exchange_jobs FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.exchange_jobs FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.exchange_jobs TO service_role;

CREATE OR REPLACE FUNCTION public.set_exchange_terms(p_organization_id TEXT, p_action_type TEXT, p_fields JSONB, p_person_rule JSONB)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.company_accounts WHERE organization_id = p_organization_id) THEN
    RAISE EXCEPTION 'company_not_found' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO public.exchange_terms (organization_id, action_type, fields, person_rule)
  VALUES (p_organization_id, p_action_type, p_fields, p_person_rule -> 'person')
  ON CONFLICT (organization_id, action_type) DO UPDATE
     SET fields = EXCLUDED.fields, person_rule = EXCLUDED.person_rule, updated_at = pg_catalog.clock_timestamp();
  PERFORM public.company_audit('exchange.terms.set', p_organization_id, 'terms', p_action_type,
    pg_catalog.jsonb_build_object('fields', p_fields) || p_person_rule);
END;
$function$;

CREATE OR REPLACE FUNCTION public.end_exchange_terms(p_organization_id TEXT, p_action_type TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  DELETE FROM public.exchange_terms WHERE organization_id = p_organization_id AND action_type = p_action_type;
  IF NOT FOUND THEN RAISE EXCEPTION 'no_terms' USING ERRCODE = 'P0001'; END IF;
  PERFORM public.company_audit('exchange.terms.ended', p_organization_id, 'terms', p_action_type, '{}'::JSONB);
END;
$function$;

-- An agent with a key of its own, hanging from one person's authority.
CREATE OR REPLACE FUNCTION public.add_exchange_agent(
  p_organization_id TEXT, p_person_authority_id UUID, p_agent TEXT, p_public_jwk JSONB, p_person_rule JSONB
) RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_authority_id UUID := public.grant_company_agent(p_organization_id, p_person_authority_id, p_agent);
BEGIN
  INSERT INTO public.exchange_agents (authority_id, organization_id, public_jwk, person_rule)
  VALUES (v_authority_id, p_organization_id, p_public_jwk, p_person_rule -> 'person');
  PERFORM public.company_audit('exchange.agent.added', p_organization_id, 'authority', v_authority_id::TEXT,
    pg_catalog.jsonb_build_object('agent', p_agent, 'public_jwk', p_public_jwk) || p_person_rule);
  RETURN v_authority_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.invite_company_passkey(
  p_organization_id TEXT, p_subject_ref TEXT, p_token_hash TEXT, p_challenge TEXT, p_expires_at TIMESTAMPTZ
) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  INSERT INTO public.company_passkey_invites (token_hash, organization_id, subject_ref, directory_user_id, challenge, expires_at)
  SELECT p_token_hash, person.organization_id, person.subject_ref, person.directory_user_id, p_challenge, p_expires_at
    FROM public.company_people AS person WHERE person.organization_id = p_organization_id AND person.subject_ref = p_subject_ref;
  IF NOT FOUND THEN RAISE EXCEPTION 'person_not_named' USING ERRCODE = 'P0001'; END IF;
  PERFORM public.company_audit('company.passkey.invited', p_organization_id, 'person', p_subject_ref, '{}'::JSONB);
END;
$function$;

-- The caller has verified the new passkey against the invite's challenge.
CREATE OR REPLACE FUNCTION public.register_company_passkey(p_token_hash TEXT, p_credential_id TEXT, p_public_key TEXT, p_counter BIGINT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_invite public.company_passkey_invites%ROWTYPE;
BEGIN
  UPDATE public.company_passkey_invites AS invite SET used_at = pg_catalog.clock_timestamp()
    FROM public.company_people AS person
   WHERE invite.token_hash = p_token_hash AND invite.used_at IS NULL AND invite.expires_at > pg_catalog.now()
     AND person.organization_id = invite.organization_id AND person.subject_ref = invite.subject_ref
     AND person.directory_user_id = invite.directory_user_id
  RETURNING invite.* INTO v_invite;
  IF NOT FOUND THEN RAISE EXCEPTION 'invite_not_usable' USING ERRCODE = 'P0001'; END IF;
  UPDATE public.company_passkeys SET ended_at = pg_catalog.clock_timestamp()
   WHERE organization_id = v_invite.organization_id AND subject_ref = v_invite.subject_ref AND ended_at IS NULL;
  INSERT INTO public.company_passkeys (credential_id, organization_id, subject_ref, directory_user_id, public_key, counter)
  VALUES (p_credential_id, v_invite.organization_id, v_invite.subject_ref, v_invite.directory_user_id, p_public_key, p_counter);
  PERFORM public.company_audit('company.passkey.registered', v_invite.organization_id, 'person', v_invite.subject_ref,
    pg_catalog.jsonb_build_object('credential_id', p_credential_id));
END;
$function$;

-- Asking twice for the same instruction finds the first question again.
CREATE OR REPLACE FUNCTION public.ask_exchange_approval(
  p_organization_id TEXT, p_authority_id UUID, p_instruction_hash TEXT, p_instruction TEXT, p_fields JSONB, p_expires_at TIMESTAMPTZ,
  p_yes_challenge TEXT, p_no_challenge TEXT
) RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_approval public.exchange_approvals%ROWTYPE;
BEGIN
  INSERT INTO public.exchange_approvals (organization_id, authority_id, subject_ref, instruction_hash, instruction, fields, expires_at, yes_challenge, no_challenge)
  SELECT p_organization_id, agent.authority_id, person.subject_ref, p_instruction_hash, p_instruction, p_fields, p_expires_at, p_yes_challenge, p_no_challenge
    FROM public.authorities AS agent
    JOIN public.authorities AS person ON person.authority_id::TEXT = agent.delegation_parent AND person.organization_id = agent.organization_id
   WHERE agent.authority_id = p_authority_id AND agent.organization_id = p_organization_id
     AND agent.status = 'active' AND agent.valid_to > pg_catalog.now()
     AND person.status = 'active' AND person.valid_to > pg_catalog.now()
  ON CONFLICT (instruction_hash) DO NOTHING
  RETURNING * INTO v_approval;
  IF FOUND THEN
    PERFORM public.company_audit('exchange.approval.asked', p_organization_id, 'approval', v_approval.approval_id::TEXT,
      pg_catalog.jsonb_build_object('authority_id', p_authority_id, 'instruction_hash', p_instruction_hash));
  ELSE
    SELECT * INTO v_approval FROM public.exchange_approvals WHERE instruction_hash = p_instruction_hash AND organization_id = p_organization_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'authority_not_active' USING ERRCODE = 'P0001'; END IF;
  END IF;
  RETURN pg_catalog.jsonb_build_object('approval_id', v_approval.approval_id, 'decision', v_approval.decision, 'expires_at', v_approval.expires_at);
END;
$function$;

-- The caller has verified the passkey signature over the challenge for this decision.
CREATE OR REPLACE FUNCTION public.answer_exchange_approval(
  p_approval_id UUID, p_decision TEXT, p_credential_id TEXT, p_counter BIGINT, p_assertion JSONB
) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_approval public.exchange_approvals%ROWTYPE;
BEGIN
  SELECT * INTO v_approval FROM public.exchange_approvals WHERE approval_id = p_approval_id FOR UPDATE;
  IF NOT FOUND OR v_approval.expires_at <= pg_catalog.now() THEN RAISE EXCEPTION 'approval_not_open' USING ERRCODE = 'P0001'; END IF;
  IF v_approval.decision IS NOT NULL THEN RAISE EXCEPTION 'approval_already_answered' USING ERRCODE = 'P0001'; END IF;
  UPDATE public.company_passkeys AS passkey SET counter = GREATEST(passkey.counter, p_counter)
    FROM public.company_people AS person
   WHERE passkey.credential_id = p_credential_id AND passkey.ended_at IS NULL
     AND passkey.organization_id = v_approval.organization_id AND passkey.subject_ref = v_approval.subject_ref
     AND person.organization_id = passkey.organization_id AND person.subject_ref = passkey.subject_ref
     AND person.directory_user_id = passkey.directory_user_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'passkey_not_usable' USING ERRCODE = 'P0001'; END IF;
  UPDATE public.exchange_approvals
     SET decision = p_decision, decided_at = pg_catalog.clock_timestamp(), credential_id = p_credential_id, assertion = p_assertion
   WHERE approval_id = p_approval_id;
  PERFORM public.company_audit('exchange.approval.answered', v_approval.organization_id, 'approval', p_approval_id::TEXT,
    pg_catalog.jsonb_build_object('decision', p_decision, 'credential_id', p_credential_id, 'instruction_hash', v_approval.instruction_hash));
END;
$function$;

-- Null when this company may still take the job. Otherwise what it may know.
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
       OR state = 'done'
       -- This company may have done it before the number was freed. It has to
       -- look, and say so, before it can take the job again.
       OR (receiver_domain = v_receiver AND state IN ('open', 'unknown')))
   ORDER BY (receiver_id = p_receiver_id) DESC, (released_at IS NULL) DESC, cleared_at DESC LIMIT 1;
  IF NOT FOUND THEN RETURN NULL; END IF;
  -- Another company learns only that the job is taken.
  RETURN pg_catalog.jsonb_build_object('taken', TRUE) || CASE WHEN v_job.receiver_id = p_receiver_id THEN pg_catalog.jsonb_build_object(
    'clearing_id', v_job.clearing_id, 'state', v_job.state, 'cleared_at', v_job.cleared_at, 'reference', v_job.reference,
    'same_instruction', v_job.instruction_hash = p_instruction_hash) ELSE '{}'::JSONB END;
END;
$function$;

-- The one place a job is taken. The caller has verified the instruction, the
-- terms and the live answer from the sending company's directory.
CREATE OR REPLACE FUNCTION public.clear_exchange_job(
  p_receiver_id TEXT, p_authority_id UUID, p_action_type TEXT, p_job TEXT, p_fields JSONB, p_total JSONB, p_details JSONB, p_details_hash TEXT,
  p_instruction TEXT, p_instruction_hash TEXT, p_signed_at TIMESTAMPTZ, p_needs_person BOOLEAN, p_confirmed_at TIMESTAMPTZ
) RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_agent public.authorities%ROWTYPE;
  v_person public.company_people%ROWTYPE;
  v_sender public.company_accounts%ROWTYPE;
  v_receiver public.company_accounts%ROWTYPE;
  v_approval public.exchange_approvals%ROWTYPE;
  v_job public.exchange_jobs%ROWTYPE;
  v_taken JSONB;
BEGIN
  SELECT * INTO v_receiver FROM public.company_accounts WHERE organization_id = p_receiver_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'company_not_found' USING ERRCODE = 'P0001'; END IF;
  -- Holding both rows means an authority that is being ended either ends first,
  -- and this stops, or ends after the job was cleared.
  SELECT agent.* INTO v_agent FROM public.authorities AS agent
    JOIN public.exchange_agents AS held ON held.authority_id = agent.authority_id
   WHERE agent.authority_id = p_authority_id AND agent.status = 'active' AND agent.valid_to > pg_catalog.clock_timestamp()
     AND p_action_type = ANY (agent.action_scopes)
     FOR SHARE OF agent;
  IF NOT FOUND THEN RAISE EXCEPTION 'may_not_act' USING ERRCODE = 'P0001'; END IF;
  PERFORM 1 FROM public.authorities AS person
   WHERE person.authority_id::TEXT = v_agent.delegation_parent AND person.status = 'active' AND person.valid_to > pg_catalog.clock_timestamp()
     FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'may_not_act' USING ERRCODE = 'P0001'; END IF;
  SELECT person.* INTO STRICT v_person FROM public.company_people AS person
    JOIN public.authorities AS held ON held.organization_id = person.organization_id AND held.subject_ref = person.subject_ref
   WHERE held.authority_id::TEXT = v_agent.delegation_parent;
  SELECT * INTO STRICT v_sender FROM public.company_accounts WHERE organization_id = v_agent.organization_id;

  v_taken := public.exchange_job_taken(p_receiver_id, v_sender.domain, p_action_type, p_job, p_instruction_hash, p_signed_at);
  IF v_taken IS NOT NULL THEN RETURN v_taken; END IF;

  SELECT * INTO v_approval FROM public.exchange_approvals WHERE instruction_hash = p_instruction_hash AND decision IS NOT NULL;
  IF v_approval.decision = 'no' THEN RAISE EXCEPTION 'person_refused' USING ERRCODE = 'P0001'; END IF;
  IF p_needs_person AND v_approval.decision IS DISTINCT FROM 'yes' THEN RAISE EXCEPTION 'person_must_approve' USING ERRCODE = 'P0001'; END IF;

  INSERT INTO public.exchange_jobs (organization_id, sender_domain, receiver_id, receiver_domain, authority_id, agent, person_name, person_email,
    action_type, job, fields, total, details, details_hash, instruction, instruction_hash, approved_at, confirmed_at)
  VALUES (v_sender.organization_id, v_sender.domain, v_receiver.organization_id, v_receiver.domain, v_agent.authority_id, v_agent.subject_ref,
    v_person.display_name, v_person.subject_ref, p_action_type, p_job, p_fields, p_total, p_details, p_details_hash, p_instruction, p_instruction_hash,
    v_approval.decided_at, p_confirmed_at)
  ON CONFLICT (sender_domain, work, job_key) WHERE state <> 'not_done' AND released_at IS NULL DO NOTHING
  RETURNING * INTO v_job;
  IF NOT FOUND THEN
    v_taken := public.exchange_job_taken(p_receiver_id, v_sender.domain, p_action_type, p_job, p_instruction_hash, p_signed_at);
    -- It was given back in between. The caller can ask again.
    IF v_taken IS NULL THEN RAISE EXCEPTION 'job changed while it was being read'; END IF;
    RETURN v_taken;
  END IF;
  PERFORM public.company_audit('exchange.job.cleared', p_receiver_id, 'job', v_job.clearing_id::TEXT,
    pg_catalog.jsonb_build_object('sender_organization_id', v_sender.organization_id, 'action_type', p_action_type, 'job', p_job, 'instruction_hash', p_instruction_hash));
  RETURN pg_catalog.jsonb_build_object('clearing_id', v_job.clearing_id, 'approved_at', v_job.approved_at,
    'person', pg_catalog.jsonb_build_object('name', v_job.person_name, 'email', v_job.person_email), 'agent', v_job.agent,
    -- A second agent may have made up a new number for the same work. Only what
    -- this receiving company has already seen itself.
    'similar', (SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('job', seen.job, 'at', seen.cleared_at)), '[]'::JSONB)
      FROM (SELECT job, cleared_at FROM public.exchange_jobs
             WHERE sender_domain = v_sender.domain AND receiver_id = p_receiver_id AND work = v_job.work AND details_hash = p_details_hash
               AND clearing_id <> v_job.clearing_id AND state <> 'not_done' AND cleared_at > pg_catalog.now() - INTERVAL '30 days'
             ORDER BY cleared_at DESC LIMIT 5) AS seen));
END;
$function$;

-- The receiving company says what happened. 'unknown' can still become an
-- answer. An answer does not change afterwards.
CREATE OR REPLACE FUNCTION public.report_exchange_job(p_receiver_id TEXT, p_clearing_id UUID, p_state TEXT, p_reference TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_job public.exchange_jobs%ROWTYPE;
BEGIN
  IF p_state NOT IN ('done', 'not_done', 'unknown') OR pg_catalog.length(p_reference) > 200 THEN RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001'; END IF;
  SELECT * INTO v_job FROM public.exchange_jobs WHERE clearing_id = p_clearing_id AND receiver_id = p_receiver_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'job_not_found' USING ERRCODE = 'P0001'; END IF;
  IF v_job.state = p_state AND v_job.reference IS NOT DISTINCT FROM p_reference THEN RETURN; END IF; -- The same report again.
  IF v_job.state IN ('done', 'not_done') THEN RAISE EXCEPTION 'outcome_already_reported' USING ERRCODE = 'P0001'; END IF;
  UPDATE public.exchange_jobs SET state = p_state, reference = p_reference, reported_at = pg_catalog.clock_timestamp() WHERE clearing_id = p_clearing_id;
  PERFORM public.company_audit('exchange.job.reported', p_receiver_id, 'job', p_clearing_id::TEXT,
    pg_catalog.jsonb_build_object('state', p_state, 'reference', p_reference));
END;
$function$;

-- The sending company frees a job number that never got an answer. Not while the
-- clearing could still be acted on, and never once the job is done. Every
-- instruction signed before that has ended: a new one is needed.
CREATE OR REPLACE FUNCTION public.release_exchange_job(p_organization_id TEXT, p_action_type TEXT, p_job TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_job public.exchange_jobs%ROWTYPE;
BEGIN
  SELECT held.* INTO v_job FROM public.exchange_jobs AS held
    JOIN public.company_accounts AS account ON account.domain = held.sender_domain
   WHERE account.organization_id = p_organization_id AND held.work = public.exchange_work(p_action_type) AND held.job_key = pg_catalog.upper(p_job)
     AND held.state <> 'not_done' AND held.released_at IS NULL
     FOR UPDATE OF held;
  IF NOT FOUND THEN RAISE EXCEPTION 'job_not_found' USING ERRCODE = 'P0001'; END IF;
  IF v_job.state = 'done' THEN RAISE EXCEPTION 'job_done' USING ERRCODE = 'P0001'; END IF;
  IF v_job.cleared_at > pg_catalog.clock_timestamp() - INTERVAL '10 minutes' THEN RAISE EXCEPTION 'job_too_recent' USING ERRCODE = 'P0001'; END IF;
  UPDATE public.exchange_jobs SET released_at = pg_catalog.clock_timestamp() WHERE clearing_id = v_job.clearing_id;
  PERFORM public.company_audit('exchange.job.released', p_organization_id, 'job', v_job.clearing_id::TEXT, '{}'::JSONB);
END;
$function$;

REVOKE ALL ON FUNCTION public.exchange_work(TEXT) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.set_exchange_terms(TEXT, TEXT, JSONB, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.set_exchange_terms(TEXT, TEXT, JSONB, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.end_exchange_terms(TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.end_exchange_terms(TEXT, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.add_exchange_agent(TEXT, UUID, TEXT, JSONB, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.add_exchange_agent(TEXT, UUID, TEXT, JSONB, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.invite_company_passkey(TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.invite_company_passkey(TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ) TO service_role;
REVOKE ALL ON FUNCTION public.register_company_passkey(TEXT, TEXT, TEXT, BIGINT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.register_company_passkey(TEXT, TEXT, TEXT, BIGINT) TO service_role;
REVOKE ALL ON FUNCTION public.ask_exchange_approval(TEXT, UUID, TEXT, TEXT, JSONB, TIMESTAMPTZ, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.ask_exchange_approval(TEXT, UUID, TEXT, TEXT, JSONB, TIMESTAMPTZ, TEXT, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.answer_exchange_approval(UUID, TEXT, TEXT, BIGINT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.answer_exchange_approval(UUID, TEXT, TEXT, BIGINT, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.exchange_job_taken(TEXT, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.exchange_job_taken(TEXT, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ) TO service_role;
REVOKE ALL ON FUNCTION public.clear_exchange_job(TEXT, UUID, TEXT, TEXT, JSONB, JSONB, JSONB, TEXT, TEXT, TEXT, TIMESTAMPTZ, BOOLEAN, TIMESTAMPTZ) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clear_exchange_job(TEXT, UUID, TEXT, TEXT, JSONB, JSONB, JSONB, TEXT, TEXT, TEXT, TIMESTAMPTZ, BOOLEAN, TIMESTAMPTZ) TO service_role;
REVOKE ALL ON FUNCTION public.report_exchange_job(TEXT, UUID, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.report_exchange_job(TEXT, UUID, TEXT, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.release_exchange_job(TEXT, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.release_exchange_job(TEXT, TEXT, TEXT) TO service_role;
