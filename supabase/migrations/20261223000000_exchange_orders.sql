-- SPDX-License-Identifier: Apache-2.0
-- An order for a company that has no account here. The buying company's agent
-- signs it, as it signs any instruction, and sends the other company a link.
-- Whoever opens the link can accept or decline.
--
-- Accepting takes the job number, by the same rule as a clearing: the index
-- exchange_jobs_once. So an order can be offered to several companies, and the
-- first one to accept has it.
--
-- We never learn who opened the link. What we keep is the name they typed.

ALTER TABLE public.exchange_jobs ALTER COLUMN receiver_id DROP NOT NULL;
-- The name typed by whoever accepted through a link. Nobody checked it.
ALTER TABLE public.exchange_jobs ADD COLUMN IF NOT EXISTS accepted_by TEXT;
ALTER TABLE public.exchange_jobs DROP CONSTRAINT IF EXISTS exchange_jobs_receiver_known;
ALTER TABLE public.exchange_jobs ADD CONSTRAINT exchange_jobs_receiver_known CHECK ((receiver_id IS NULL) = (accepted_by IS NOT NULL));

CREATE TABLE IF NOT EXISTS public.exchange_orders (
  order_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id TEXT NOT NULL REFERENCES public.company_accounts (organization_id),
  authority_id UUID NOT NULL REFERENCES public.exchange_agents (authority_id),
  -- Where the agent said it was sending the order. Nobody proved it.
  receiver_domain TEXT NOT NULL,
  job TEXT NOT NULL,
  fields JSONB NOT NULL,
  total JSONB NOT NULL,
  details JSONB NOT NULL,
  details_hash TEXT NOT NULL,
  instruction TEXT NOT NULL,
  instruction_hash TEXT NOT NULL UNIQUE,
  signed_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  state TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'accepted', 'declined', 'withdrawn', 'replaced')),
  answered_by TEXT CHECK (length(answered_by) <= 200),
  answered_at TIMESTAMPTZ,
  clearing_id UUID REFERENCES public.exchange_jobs (clearing_id),
  CHECK ((state = 'waiting') = (answered_at IS NULL)),
  CHECK ((state = 'accepted') = (clearing_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_exchange_orders_organization ON public.exchange_orders (organization_id);
-- One open offer for a job to one company. Two that arrive together cannot both stay.
CREATE UNIQUE INDEX IF NOT EXISTS exchange_orders_one_offer ON public.exchange_orders (organization_id, receiver_domain, pg_catalog.upper(job)) WHERE state = 'waiting';

ALTER TABLE public.exchange_orders ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.exchange_orders;
CREATE POLICY service_role_read ON public.exchange_orders FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.exchange_orders FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.exchange_orders TO service_role;

-- What became of an order, read in one step, so that an acceptance saved at the
-- same moment is not mistaken for somebody else's. Beyond what is stored:
--   taken       another company has the job
--   given_back  the job number was given back after this order was signed, which
--               ended every order signed before that
--   refused     the person who was asked said no
-- Running out is left to the caller, which knows its own clock.
CREATE OR REPLACE FUNCTION public.exchange_order_state(p_order_id UUID)
RETURNS JSONB LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  SELECT pg_catalog.jsonb_build_object('clearing_id', offered.clearing_id, 'state', CASE
      WHEN offered.state <> 'waiting' THEN offered.state
      WHEN job.known ? 'withdrawn' THEN 'given_back'
      WHEN job.known IS NOT NULL THEN 'taken'
      -- A company at this same address cleared the job earlier and never said what
      -- happened. It may have done it, so it has to say so first.
      WHEN EXISTS (SELECT 1 FROM public.exchange_jobs AS held
        WHERE held.sender_domain = sender.domain AND held.work = 'order.place' AND held.job_key = pg_catalog.upper(offered.job)
          AND held.receiver_domain = offered.receiver_domain AND held.state IN ('open', 'unknown')) THEN 'taken'
      WHEN EXISTS (SELECT 1 FROM public.exchange_approvals AS asked WHERE asked.instruction_hash = offered.instruction_hash AND asked.decision = 'no') THEN 'refused'
      ELSE 'waiting' END)
    FROM public.exchange_orders AS offered
    JOIN public.company_accounts AS sender ON sender.organization_id = offered.organization_id
    CROSS JOIN LATERAL (SELECT public.exchange_job_taken(NULL, sender.domain, 'order.place', offered.job, offered.instruction_hash, offered.signed_at) AS known) AS job
   WHERE offered.order_id = p_order_id;
$function$;

-- What the company page lists: the orders that can still be accepted, then the
-- ones declined in the last 30 days.
CREATE OR REPLACE FUNCTION public.open_exchange_orders(p_organization_id TEXT)
RETURNS JSONB LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.to_jsonb(listed) ORDER BY listed.state DESC, listed.created_at DESC), '[]'::JSONB) FROM (
    SELECT order_id, receiver_domain, job, state, created_at, answered_at, expires_at FROM public.exchange_orders
     WHERE organization_id = p_organization_id AND (
       (state = 'waiting' AND expires_at > pg_catalog.now() AND public.exchange_order_state(order_id)->>'state' = 'waiting')
       OR (state = 'declined' AND answered_at > pg_catalog.now() - INTERVAL '30 days'))
     ORDER BY state DESC, created_at DESC LIMIT 100) AS listed;
$function$;

-- What was done through the link was not done by the company the order belongs to.
CREATE OR REPLACE FUNCTION public.order_link_audit(p_event TEXT, p_organization_id TEXT, p_order_id UUID, p_detail JSONB)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $function$
  INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, before_state, after_state)
  VALUES (p_event, 'order-link', 'system', 'order', p_order_id::TEXT, pg_catalog.split_part(p_event, '.', 3), NULL,
          p_detail || pg_catalog.jsonb_build_object('organization_id', p_organization_id));
$function$;

-- The caller has verified the instruction. Offering takes nothing yet. The same
-- instruction finds the same order again. Of two for the same job and the same
-- company the one signed last counts, whichever arrives last. The link of the
-- other stops working.
CREATE OR REPLACE FUNCTION public.offer_exchange_order(
  p_authority_id UUID, p_receiver_domain TEXT, p_job TEXT, p_fields JSONB, p_total JSONB, p_details JSONB, p_details_hash TEXT,
  p_instruction TEXT, p_instruction_hash TEXT, p_signed_at TIMESTAMPTZ, p_expires_at TIMESTAMPTZ
) RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_order public.exchange_orders%ROWTYPE;
  v_organization_id TEXT := (SELECT organization_id FROM public.exchange_agents WHERE authority_id = p_authority_id);
  v_before UUID;
  v_late BOOLEAN;
BEGIN
  FOR v_before IN UPDATE public.exchange_orders SET state = 'replaced', answered_at = pg_catalog.clock_timestamp()
    WHERE organization_id = v_organization_id AND receiver_domain = p_receiver_domain AND pg_catalog.upper(job) = pg_catalog.upper(p_job)
      AND state = 'waiting' AND signed_at <= p_signed_at AND instruction_hash <> p_instruction_hash RETURNING order_id
  LOOP
    PERFORM public.company_audit('exchange.order.replaced', v_organization_id, 'order', v_before::TEXT, pg_catalog.jsonb_build_object('by_instruction_hash', p_instruction_hash));
  END LOOP;
  v_late := EXISTS (SELECT 1 FROM public.exchange_orders
    WHERE organization_id = v_organization_id AND receiver_domain = p_receiver_domain AND pg_catalog.upper(job) = pg_catalog.upper(p_job) AND signed_at > p_signed_at);
  INSERT INTO public.exchange_orders (organization_id, authority_id, receiver_domain, job, fields, total, details, details_hash, instruction, instruction_hash, signed_at, expires_at, state, answered_at)
  SELECT agent.organization_id, agent.authority_id, p_receiver_domain, p_job, p_fields, p_total, p_details, p_details_hash, p_instruction, p_instruction_hash, p_signed_at, p_expires_at,
         CASE WHEN v_late THEN 'replaced' ELSE 'waiting' END, CASE WHEN v_late THEN pg_catalog.clock_timestamp() END
    FROM public.authorities AS agent
    JOIN public.exchange_agents AS held ON held.authority_id = agent.authority_id
    JOIN public.authorities AS person ON person.authority_id::TEXT = agent.delegation_parent AND person.organization_id = agent.organization_id
   WHERE agent.authority_id = p_authority_id AND 'order.place' = ANY (agent.action_scopes)
     AND agent.status = 'active' AND agent.valid_to > pg_catalog.now()
     AND person.status = 'active' AND person.valid_to > pg_catalog.now()
  ON CONFLICT (instruction_hash) DO NOTHING
  RETURNING * INTO v_order;
  IF FOUND THEN
    PERFORM public.company_audit('exchange.order.offered', v_order.organization_id, 'order', v_order.order_id::TEXT,
      pg_catalog.jsonb_build_object('authority_id', p_authority_id, 'to', p_receiver_domain, 'job', p_job, 'instruction_hash', p_instruction_hash, 'state', v_order.state));
  ELSE
    SELECT * INTO v_order FROM public.exchange_orders WHERE instruction_hash = p_instruction_hash AND authority_id = p_authority_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'may_not_act' USING ERRCODE = 'P0001'; END IF;
  END IF;
  RETURN v_order.order_id;
END;
$function$;

-- The caller has checked the link and has the live answer from the buying
-- company's directory. Taking the job and accepting the order are one step, so a
-- lost reply leaves nothing half done: asking again finds the same acceptance.
CREATE OR REPLACE FUNCTION public.accept_exchange_order(
  p_order_id UUID, p_name TEXT, p_reference TEXT, p_needs_person BOOLEAN, p_confirmed_at TIMESTAMPTZ
) RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_order public.exchange_orders%ROWTYPE;
  v_agent public.authorities%ROWTYPE;
  v_person public.company_people%ROWTYPE;
  v_sender public.company_accounts%ROWTYPE;
  v_approval public.exchange_approvals%ROWTYPE;
  v_state TEXT;
  v_clearing_id UUID;
BEGIN
  IF p_name IS NULL OR pg_catalog.length(p_name) NOT BETWEEN 1 AND 200 OR pg_catalog.length(p_reference) > 200 THEN
    RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001';
  END IF;
  SELECT * INTO v_order FROM public.exchange_orders WHERE order_id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'order_not_found' USING ERRCODE = 'P0001'; END IF;
  IF v_order.state = 'accepted' THEN RETURN pg_catalog.jsonb_build_object('clearing_id', v_order.clearing_id, 'before', TRUE); END IF;
  IF v_order.state <> 'waiting' OR v_order.expires_at <= pg_catalog.clock_timestamp() THEN RAISE EXCEPTION 'order_not_open' USING ERRCODE = 'P0001'; END IF;

  -- As in clear_exchange_job: holding both rows means an authority that is being
  -- ended either ends first, and this stops, or ends after the order was accepted.
  SELECT * INTO v_agent FROM public.authorities
   WHERE authority_id = v_order.authority_id AND status = 'active' AND valid_to > pg_catalog.clock_timestamp() AND 'order.place' = ANY (action_scopes)
     FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'may_not_act' USING ERRCODE = 'P0001'; END IF;
  PERFORM 1 FROM public.authorities AS person
   WHERE person.authority_id::TEXT = v_agent.delegation_parent AND person.status = 'active' AND person.valid_to > pg_catalog.clock_timestamp()
     FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'may_not_act' USING ERRCODE = 'P0001'; END IF;
  SELECT person.* INTO STRICT v_person FROM public.company_people AS person
    JOIN public.authorities AS held ON held.organization_id = person.organization_id AND held.subject_ref = person.subject_ref
   WHERE held.authority_id::TEXT = v_agent.delegation_parent;
  SELECT * INTO STRICT v_sender FROM public.company_accounts WHERE organization_id = v_order.organization_id;

  v_state := public.exchange_order_state(p_order_id)->>'state';
  IF v_state IN ('taken', 'given_back') THEN RETURN pg_catalog.jsonb_build_object('state', v_state); END IF;

  SELECT * INTO v_approval FROM public.exchange_approvals WHERE instruction_hash = v_order.instruction_hash AND decision IS NOT NULL;
  IF v_approval.decision = 'no' THEN RAISE EXCEPTION 'person_refused' USING ERRCODE = 'P0001'; END IF;
  IF p_needs_person AND v_approval.decision IS DISTINCT FROM 'yes' THEN RAISE EXCEPTION 'person_must_approve' USING ERRCODE = 'P0001'; END IF;

  -- Accepted is an answer already: the state is 'done' from the start, so
  -- neither company can free the number afterwards.
  INSERT INTO public.exchange_jobs (organization_id, sender_domain, receiver_id, receiver_domain, authority_id, agent, person_name, person_email,
    action_type, job, fields, total, details, details_hash, instruction, instruction_hash, approved_at, confirmed_at, state, reference, reported_at, accepted_by)
  VALUES (v_sender.organization_id, v_sender.domain, NULL, v_order.receiver_domain, v_agent.authority_id, v_agent.subject_ref, v_person.display_name, v_person.subject_ref,
    'order.place', v_order.job, v_order.fields, v_order.total, v_order.details, v_order.details_hash, v_order.instruction, v_order.instruction_hash,
    v_approval.decided_at, p_confirmed_at, 'done', p_reference, pg_catalog.clock_timestamp(), p_name)
  ON CONFLICT (sender_domain, work, job_key) WHERE state <> 'not_done' AND released_at IS NULL DO NOTHING
  RETURNING clearing_id INTO v_clearing_id;
  IF NOT FOUND THEN RETURN pg_catalog.jsonb_build_object('state', 'taken'); END IF;
  UPDATE public.exchange_orders SET state = 'accepted', answered_by = p_name, answered_at = pg_catalog.clock_timestamp(), clearing_id = v_clearing_id
   WHERE order_id = p_order_id;
  PERFORM public.order_link_audit('exchange.order.accepted', v_order.organization_id, p_order_id,
    pg_catalog.jsonb_build_object('clearing_id', v_clearing_id, 'to', v_order.receiver_domain, 'job', v_order.job, 'instruction_hash', v_order.instruction_hash));
  RETURN pg_catalog.jsonb_build_object('clearing_id', v_clearing_id);
END;
$function$;

-- Declined through the link, or taken back by the company that sent it. Neither
-- touches the job number, which was never taken.
CREATE OR REPLACE FUNCTION public.close_exchange_order(p_order_id UUID, p_state TEXT, p_organization_id TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_order public.exchange_orders%ROWTYPE;
BEGIN
  IF p_state NOT IN ('declined', 'withdrawn') OR (p_state = 'withdrawn') <> (p_organization_id IS NOT NULL) THEN RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001'; END IF;
  SELECT * INTO v_order FROM public.exchange_orders WHERE order_id = p_order_id AND (p_organization_id IS NULL OR organization_id = p_organization_id) FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'order_not_found' USING ERRCODE = 'P0001'; END IF;
  IF v_order.state = p_state THEN RETURN; END IF;
  IF v_order.state = 'accepted' THEN RAISE EXCEPTION 'order_already_accepted' USING ERRCODE = 'P0001'; END IF;
  IF v_order.state <> 'waiting' THEN RAISE EXCEPTION 'order_not_open' USING ERRCODE = 'P0001'; END IF;
  UPDATE public.exchange_orders SET state = p_state, answered_at = pg_catalog.clock_timestamp() WHERE order_id = p_order_id;
  IF p_state = 'declined' THEN PERFORM public.order_link_audit('exchange.order.declined', v_order.organization_id, p_order_id, '{}'::JSONB);
  ELSE PERFORM public.company_audit('exchange.order.withdrawn', v_order.organization_id, 'order', p_order_id::TEXT, '{}'::JSONB);
  END IF;
END;
$function$;

REVOKE ALL ON FUNCTION public.order_link_audit(TEXT, TEXT, UUID, JSONB) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.exchange_order_state(UUID) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.exchange_order_state(UUID) TO service_role;
REVOKE ALL ON FUNCTION public.open_exchange_orders(TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.open_exchange_orders(TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.offer_exchange_order(UUID, TEXT, TEXT, JSONB, JSONB, JSONB, TEXT, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.offer_exchange_order(UUID, TEXT, TEXT, JSONB, JSONB, JSONB, TEXT, TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ) TO service_role;
REVOKE ALL ON FUNCTION public.accept_exchange_order(UUID, TEXT, TEXT, BOOLEAN, TIMESTAMPTZ) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.accept_exchange_order(UUID, TEXT, TEXT, BOOLEAN, TIMESTAMPTZ) TO service_role;
REVOKE ALL ON FUNCTION public.close_exchange_order(UUID, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.close_exchange_order(UUID, TEXT, TEXT) TO service_role;
