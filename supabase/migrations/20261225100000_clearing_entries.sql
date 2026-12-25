-- SPDX-License-Identifier: Apache-2.0
-- The clearinghouse: a company says which orders and which bank accounts are its
-- own, signed with the key in its own DNS. It is known by its domain only and
-- has no account and no password here.
--
-- We keep a lookup value made from the fingerprint with a key of ours, and the
-- signed text sealed. No order number, amount or bank account is here in the
-- clear. Whether a signature holds is decided by the caller, against the
-- company's DNS as it is at that moment, and again by whoever asks.

CREATE TABLE IF NOT EXISTS public.clearing_members (
  domain TEXT PRIMARY KEY CHECK (domain ~ '^[a-z0-9.-]{4,253}$'),
  since TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- The web address as the eye takes it, to point out look-alikes, and the
  -- forms of it with one letter left out.
  skeletons TEXT[] NOT NULL,
  near TEXT[] NOT NULL,
  registrable TEXT NOT NULL,
  -- Set by hand, for a plan by agreement. Payments are in clearing_subscriptions.
  plan TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'business', 'enterprise')),
  plan_until TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_clearing_members_skeletons ON public.clearing_members USING gin (skeletons);
CREATE INDEX IF NOT EXISTS idx_clearing_members_near ON public.clearing_members USING gin (near);

-- The keys a company has used here, each since when by our clock. A new owner of
-- the web address has none of them.
CREATE TABLE IF NOT EXISTS public.clearing_member_keys (
  domain TEXT NOT NULL REFERENCES public.clearing_members (domain),
  key TEXT NOT NULL CHECK (length(key) BETWEEN 1 AND 128),
  first_seen TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (domain, key)
);

-- What a company took back. Kept also when no entry matches, since it may come
-- later. An entry holds only when it was signed after this.
CREATE TABLE IF NOT EXISTS public.clearing_take_backs (
  domain TEXT NOT NULL REFERENCES public.clearing_members (domain),
  kind TEXT NOT NULL CHECK (kind IN ('order', 'account')),
  lookup TEXT NOT NULL CHECK (lookup ~ '^[A-Za-z0-9_-]{43}$'),
  signed TEXT NOT NULL CHECK (signed LIKE 'epenc:v1:%'),
  -- When the company signed it.
  at TIMESTAMPTZ NOT NULL,
  -- The same order without its ZIP, as in clearing_entries. The lookup itself when that is not known.
  placeless TEXT NOT NULL CHECK (placeless ~ '^[A-Za-z0-9_-]{43}$'),
  -- As it was signed. True: another version took its place, and only this one
  -- ended. False: the order was canceled, with a ZIP and without. The last of each is kept.
  replaced BOOLEAN NOT NULL,
  PRIMARY KEY (domain, kind, lookup, replaced)
);
CREATE INDEX IF NOT EXISTS idx_clearing_take_backs_placeless ON public.clearing_take_backs (domain, kind, placeless);

CREATE TABLE IF NOT EXISTS public.clearing_entries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  domain TEXT NOT NULL REFERENCES public.clearing_members (domain),
  kind TEXT NOT NULL CHECK (kind IN ('order', 'account')),
  lookup TEXT NOT NULL CHECK (lookup ~ '^[A-Za-z0-9_-]{43}$'),
  -- The same order without where it goes, since taking that back ends this too.
  -- For anything else the lookup itself.
  placeless TEXT NOT NULL CHECK (placeless ~ '^[A-Za-z0-9_-]{43}$'),
  signed TEXT NOT NULL CHECK (signed LIKE 'epenc:v1:%'),
  key TEXT NOT NULL,
  signed_at TIMESTAMPTZ NOT NULL,
  holds_until TIMESTAMPTZ NOT NULL,
  -- Locked by the company with its own key. We cannot read it.
  note TEXT NOT NULL CHECK (length(note) <= 1024),
  -- Signed for an AI agent. What a person signs for the same facts takes its place.
  agent BOOLEAN NOT NULL,
  -- When it first came in, by our clock. Kept through renewals.
  put_in TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  checks INTEGER NOT NULL DEFAULT 0,
  last_checked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE UNIQUE INDEX IF NOT EXISTS clearing_entries_one ON public.clearing_entries (domain, kind, lookup);
CREATE INDEX IF NOT EXISTS idx_clearing_entries_placeless ON public.clearing_entries (domain, kind, placeless);
CREATE INDEX IF NOT EXISTS idx_clearing_entries_newest ON public.clearing_entries (domain, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_clearing_entries_holding ON public.clearing_entries (domain, kind, holds_until);

-- How often a company was asked about, also a company that is not here.
CREATE TABLE IF NOT EXISTS public.clearing_days (
  domain TEXT NOT NULL CHECK (domain ~ '^[a-z0-9.-]{4,253}$'),
  day DATE NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('order', 'account')),
  cleared INTEGER NOT NULL DEFAULT 0,
  refused INTEGER NOT NULL DEFAULT 0,
  outsider BOOLEAN NOT NULL,
  PRIMARY KEY (domain, day, kind)
);
CREATE INDEX IF NOT EXISTS idx_clearing_days_outsiders ON public.clearing_days (day) WHERE outsider;
-- How many web addresses of companies that are not here were counted that day.
CREATE TABLE IF NOT EXISTS public.clearing_outsider_days (
  day DATE PRIMARY KEY,
  domains INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS public.clearing_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  domain TEXT NOT NULL REFERENCES public.clearing_members (domain),
  at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  kind TEXT NOT NULL CHECK (kind IN ('order', 'account')),
  -- Sealed: what somebody writes here may hold an account number.
  what TEXT NOT NULL CHECK (what LIKE 'epenc:v1:%' AND length(what) <= 12000),
  contact TEXT CHECK (contact LIKE 'epenc:v1:%' AND length(contact) <= 2000),
  seen_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_clearing_reports_domain ON public.clearing_reports (domain, at DESC);

-- What the payment provider told us. It may come before the company joins.
CREATE TABLE IF NOT EXISTS public.clearing_subscriptions (
  id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 255),
  domain TEXT CHECK (domain ~ '^[a-z0-9.-]{4,253}$'),
  customer TEXT CHECK (length(customer) <= 255),
  paused BOOLEAN NOT NULL DEFAULT FALSE,
  -- Ended is for good, also when the news of the payment arrives after it.
  ended_at TIMESTAMPTZ,
  -- The time of the newest news about it, so that older news changes nothing.
  event_at BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_clearing_subscriptions_domain ON public.clearing_subscriptions (domain);

ALTER TABLE public.clearing_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.clearing_member_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.clearing_take_backs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.clearing_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.clearing_days ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.clearing_outsider_days ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.clearing_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.clearing_subscriptions ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.clearing_members;
CREATE POLICY service_role_read ON public.clearing_members FOR SELECT TO service_role USING (true);
DROP POLICY IF EXISTS service_role_read ON public.clearing_member_keys;
CREATE POLICY service_role_read ON public.clearing_member_keys FOR SELECT TO service_role USING (true);
DROP POLICY IF EXISTS service_role_read ON public.clearing_take_backs;
CREATE POLICY service_role_read ON public.clearing_take_backs FOR SELECT TO service_role USING (true);
DROP POLICY IF EXISTS service_role_read ON public.clearing_entries;
CREATE POLICY service_role_read ON public.clearing_entries FOR SELECT TO service_role USING (true);
DROP POLICY IF EXISTS service_role_read ON public.clearing_days;
CREATE POLICY service_role_read ON public.clearing_days FOR SELECT TO service_role USING (true);
DROP POLICY IF EXISTS service_role_read ON public.clearing_outsider_days;
CREATE POLICY service_role_read ON public.clearing_outsider_days FOR SELECT TO service_role USING (true);
DROP POLICY IF EXISTS service_role_read ON public.clearing_reports;
CREATE POLICY service_role_read ON public.clearing_reports FOR SELECT TO service_role USING (true);
DROP POLICY IF EXISTS service_role_read ON public.clearing_subscriptions;
CREATE POLICY service_role_read ON public.clearing_subscriptions FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.clearing_members, public.clearing_member_keys, public.clearing_take_backs, public.clearing_entries, public.clearing_days, public.clearing_outsider_days, public.clearing_reports, public.clearing_subscriptions FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.clearing_members, public.clearing_member_keys, public.clearing_take_backs, public.clearing_entries, public.clearing_days, public.clearing_outsider_days, public.clearing_reports, public.clearing_subscriptions TO service_role;

CREATE OR REPLACE FUNCTION public.clearing_audit(p_event TEXT, p_domain TEXT, p_detail JSONB)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $function$
  INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, before_state, after_state)
  VALUES (p_event, p_domain, 'system', 'company', p_domain, pg_catalog.split_part(p_event, '.', 2), NULL, p_detail);
$function$;

CREATE OR REPLACE FUNCTION public.clearing_plan(p_domain TEXT)
RETURNS TEXT LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  SELECT CASE
    WHEN member.plan = 'enterprise' AND (member.plan_until IS NULL OR member.plan_until > pg_catalog.clock_timestamp()) THEN 'enterprise'
    WHEN EXISTS (SELECT 1 FROM public.clearing_subscriptions AS paid WHERE paid.domain = p_domain AND paid.ended_at IS NULL AND NOT paid.paused) THEN 'business'
    WHEN member.plan = 'business' AND (member.plan_until IS NULL OR member.plan_until > pg_catalog.clock_timestamp()) THEN 'business'
    ELSE 'free' END
    FROM public.clearing_members AS member WHERE member.domain = p_domain;
$function$;

-- Did the company take these facts back, at or after the time this was signed?
CREATE OR REPLACE FUNCTION public.clearing_ended(p_domain TEXT, p_kind TEXT, p_lookup TEXT, p_placeless TEXT, p_signed_at TIMESTAMPTZ)
RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  SELECT EXISTS (SELECT 1 FROM public.clearing_take_backs WHERE domain = p_domain AND kind = p_kind AND lookup IN (p_lookup, p_placeless) AND (lookup = p_lookup OR NOT replaced) AND at >= p_signed_at);
$function$;

-- How many orders and accounts hold now, of those signed with these keys.
CREATE OR REPLACE FUNCTION public.clearing_open(p_domain TEXT, p_keys JSONB)
RETURNS TABLE (orders INTEGER, accounts INTEGER) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  SELECT (pg_catalog.count(*) FILTER (WHERE entry.kind = 'order'))::INTEGER, (pg_catalog.count(*) FILTER (WHERE entry.kind = 'account'))::INTEGER
    FROM public.clearing_entries AS entry
   WHERE entry.domain = p_domain AND entry.holds_until > pg_catalog.clock_timestamp()
     AND entry.key IN (SELECT pg_catalog.jsonb_array_elements_text(p_keys))
     AND NOT EXISTS (SELECT 1 FROM public.clearing_take_backs AS back WHERE back.domain = p_domain AND back.kind = entry.kind AND back.lookup = entry.lookup AND back.at >= entry.signed_at)
     AND NOT EXISTS (SELECT 1 FROM public.clearing_take_backs AS back WHERE back.domain = p_domain AND back.kind = entry.kind AND back.lookup = entry.placeless AND NOT back.replaced AND back.at >= entry.signed_at);
$function$;

-- Does any of them hold? It stops at the first one it finds.
CREATE OR REPLACE FUNCTION public.clearing_any(p_domain TEXT, p_kind TEXT, p_keys JSONB)
RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  SELECT EXISTS (SELECT 1 FROM public.clearing_entries AS entry
    WHERE entry.domain = p_domain AND entry.kind = p_kind AND entry.holds_until > pg_catalog.clock_timestamp()
      AND entry.key = ANY (ARRAY(SELECT pg_catalog.jsonb_array_elements_text(p_keys)))
      AND NOT public.clearing_ended(entry.domain, entry.kind, entry.lookup, entry.placeless, entry.signed_at));
$function$;

-- The caller has checked a signed request against a key in the domain's DNS.
-- The member and its first key come in together.
CREATE OR REPLACE FUNCTION public.clearing_join(p_domain TEXT, p_skeletons JSONB, p_near JSONB, p_registrable TEXT, p_key TEXT)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_since TIMESTAMPTZ;
BEGIN
  INSERT INTO public.clearing_members (domain, skeletons, near, registrable)
  VALUES (p_domain, ARRAY(SELECT pg_catalog.jsonb_array_elements_text(p_skeletons)), ARRAY(SELECT pg_catalog.jsonb_array_elements_text(p_near)), p_registrable)
  ON CONFLICT (domain) DO NOTHING RETURNING since INTO v_since;
  IF FOUND THEN
    INSERT INTO public.clearing_member_keys (domain, key) VALUES (p_domain, p_key);
    PERFORM public.clearing_audit('clearing.joined', p_domain, '{}'::JSONB);
  ELSE SELECT since INTO v_since FROM public.clearing_members WHERE domain = p_domain;
  END IF;
  RETURN pg_catalog.jsonb_build_object('since', v_since);
END;
$function$;

-- Every signed call comes through here, after the signature holds. A key we know,
-- or one that stands in the DNS beside a key we know, is the same company. When
-- none of the company's keys is left there, whoever has the web address now
-- starts with nothing. What was paid for stays.
CREATE OR REPLACE FUNCTION public.clearing_arrive(p_domain TEXT, p_key TEXT, p_keys_now JSONB, p_agent BOOLEAN)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  PERFORM 1 FROM public.clearing_members WHERE domain = p_domain FOR UPDATE;
  IF NOT FOUND OR EXISTS (SELECT 1 FROM public.clearing_member_keys WHERE domain = p_domain AND key = p_key) THEN RETURN; END IF;
  IF NOT EXISTS (SELECT 1 FROM public.clearing_member_keys
      WHERE domain = p_domain AND key IN (SELECT pg_catalog.jsonb_array_elements_text(p_keys_now))) THEN
    IF p_agent THEN RAISE EXCEPTION 'not_joined' USING ERRCODE = 'P0001'; END IF;
    DELETE FROM public.clearing_entries WHERE domain = p_domain;
    DELETE FROM public.clearing_take_backs WHERE domain = p_domain;
    DELETE FROM public.clearing_reports WHERE domain = p_domain;
    DELETE FROM public.clearing_days WHERE domain = p_domain;
    DELETE FROM public.clearing_member_keys WHERE domain = p_domain;
    UPDATE public.clearing_members SET since = pg_catalog.clock_timestamp() WHERE domain = p_domain;
    PERFORM public.clearing_audit('clearing.started_over', p_domain, '{}'::JSONB);
  END IF;
  INSERT INTO public.clearing_member_keys (domain, key) VALUES (p_domain, p_key);
END;
$function$;

-- p_exact are the forms that are a member's own name, p_any the forms that may
-- stand in one, p_near those that may match a name with one letter left out.
CREATE OR REPLACE FUNCTION public.clearing_company(p_domain TEXT, p_registrable TEXT, p_exact JSONB, p_any JSONB, p_near JSONB, p_keys JSONB)
RETURNS JSONB LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  WITH asked AS (SELECT
    ARRAY(SELECT pg_catalog.jsonb_array_elements_text(p_exact)) AS exact,
    ARRAY(SELECT pg_catalog.jsonb_array_elements_text(p_any)) AS anyw,
    ARRAY(SELECT pg_catalog.jsonb_array_elements_text(p_near)) AS near)
  SELECT pg_catalog.jsonb_build_object(
    'since', (SELECT since FROM public.clearing_members WHERE domain = p_domain),
    'order', public.clearing_any(p_domain, 'order', p_keys),
    'account', public.clearing_any(p_domain, 'account', p_keys),
    'alike', COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('domain', found.domain, 'since', found.since) ORDER BY found.rank, found.since, found.domain) FROM (
      -- One for each registered name, or free names under one would crowd the others out.
      SELECT * FROM (SELECT DISTINCT ON (member.registrable) member.domain, member.since, CASE WHEN member.skeletons && asked.exact THEN 0 ELSE 1 END AS rank
          FROM public.clearing_members AS member, asked
         WHERE member.registrable <> p_registrable
           AND (member.skeletons && asked.exact OR member.skeletons && asked.anyw OR member.near && asked.near)
         ORDER BY member.registrable, rank, member.since, member.domain) AS named
       ORDER BY rank, since, domain LIMIT 50) AS found), '[]'::JSONB));
$function$;

-- The badge is on only for a company that joined, while its web address shows a
-- key that was used here.
CREATE OR REPLACE FUNCTION public.clearing_badge(p_domain TEXT, p_keys JSONB)
RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  SELECT EXISTS (SELECT 1 FROM public.clearing_member_keys WHERE domain = p_domain AND key IN (SELECT pg_catalog.jsonb_array_elements_text(p_keys)));
$function$;

-- Keeps signed entries, all of them or none. The caller has checked each one.
-- p_take_backs are the versions that these replace. They end in the same step, so
-- a full plan never leaves a company with the old one gone and the new one out.
-- p_agent is true when the request came from a key that only AI agents use.
-- Such a key cannot undo what another key of the company did. What was canceled or
-- replaced is skipped, unless a person says to put it in again (p_again); the
-- answer lists where in the request those stood. p_keys are the keys the web address
-- shows now: only what they signed takes room in the plan.
CREATE OR REPLACE FUNCTION public.clearing_keep(p_domain TEXT, p_key TEXT, p_agent BOOLEAN, p_entries JSONB, p_keys JSONB, p_again BOOLEAN, p_take_backs JSONB)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_item JSONB;
  v_row public.clearing_entries%ROWTYPE;
  v_kept INTEGER := 0;
  v_already INTEGER := 0;
  v_plan TEXT;
  v_before RECORD;
  v_after RECORD;
  v_most INTEGER;
  v_gone JSONB := '{}'::JSONB; -- What clearing_take_back answers, when something is replaced.
  v_replaces BOOLEAN := pg_catalog.jsonb_array_length(p_take_backs) > 0;
  v_signed_at TIMESTAMPTZ;
  v_back TIMESTAMPTZ;
  v_own TIMESTAMPTZ;
  v_ended TIMESTAMPTZ;
  v_found BOOLEAN;
  v_agent BOOLEAN;
  v_at BIGINT;
  v_skipped BIGINT[] := '{}';
BEGIN
  IF pg_catalog.jsonb_typeof(p_entries) <> 'array' OR pg_catalog.jsonb_array_length(p_entries) NOT BETWEEN 1 AND 200 THEN
    RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001';
  END IF;
  -- One company at a time, so parallel uploads cannot pass the limit together.
  PERFORM 1 FROM public.clearing_members WHERE domain = p_domain FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'not_joined' USING ERRCODE = 'P0001'; END IF;
  SELECT * INTO v_before FROM public.clearing_open(p_domain, p_keys);

  -- Long after it ran out, so that no older signature on the same facts can still hold.
  DELETE FROM public.clearing_entries WHERE domain = p_domain AND holds_until < pg_catalog.clock_timestamp() - INTERVAL '400 days';
  DELETE FROM public.clearing_take_backs WHERE domain = p_domain AND at < pg_catalog.clock_timestamp() - INTERVAL '400 days';

  -- What is replaced has to hold still, and be a row this key may see. Else
  -- somebody canceled or changed it since the caller looked.
  IF EXISTS (SELECT 1 FROM pg_catalog.jsonb_array_elements(p_take_backs) AS gone WHERE NOT EXISTS (SELECT 1 FROM public.clearing_entries AS entry
      WHERE entry.domain = p_domain AND entry.kind = gone.value->>'kind' AND entry.lookup = gone.value->>'lookup' AND entry.holds_until > pg_catalog.clock_timestamp()
        AND (entry.key = p_key OR entry.put_in >= (SELECT first_seen FROM public.clearing_member_keys WHERE domain = p_domain AND key = p_key))
        AND NOT public.clearing_ended(entry.domain, entry.kind, entry.lookup, entry.placeless, entry.signed_at))) THEN
    RAISE EXCEPTION 'out_of_date' USING ERRCODE = 'P0001';
  END IF;

  -- First: which of these were ended before? A new signature is no reason to
  -- bring those back: an old page or a nightly job signs anew without knowing.
  FOR v_item, v_at IN SELECT value, ordinality - 1 FROM pg_catalog.jsonb_array_elements(p_entries) WITH ORDINALITY ORDER BY ordinality LOOP
    v_signed_at := (v_item->>'signed_at')::TIMESTAMPTZ;
    SELECT * INTO v_row FROM public.clearing_entries WHERE domain = p_domain AND kind = v_item->>'kind' AND lookup = v_item->>'lookup';
    v_found := FOUND;
    -- The last take-back that a reader of this order is shown, also one from this very call.
    SELECT pg_catalog.max(at) INTO v_back FROM (
      SELECT at FROM public.clearing_take_backs WHERE domain = p_domain AND kind = v_item->>'kind' AND lookup IN (v_item->>'lookup', v_item->>'placeless') AND (lookup = v_item->>'lookup' OR NOT replaced)
      UNION ALL SELECT (gone.value->>'at')::TIMESTAMPTZ FROM pg_catalog.jsonb_array_elements(p_take_backs) AS gone WHERE gone.value->>'kind' = v_item->>'kind' AND gone.value->>'lookup' = v_item->>'lookup') AS shown;
    -- The last time this very version was ended, either way.
    SELECT pg_catalog.max(at) INTO v_own FROM public.clearing_take_backs WHERE domain = p_domain AND kind = v_item->>'kind' AND lookup = v_item->>'lookup';
    -- The last time this order was canceled, with whatever ZIP it had then. It was
    -- replaced as a whole when no version with this number and total clears now.
    SELECT pg_catalog.max(at) INTO v_ended FROM public.clearing_take_backs WHERE domain = p_domain AND kind = v_item->>'kind' AND placeless = v_item->>'placeless'
      AND (NOT replaced OR NOT EXISTS (SELECT 1 FROM public.clearing_entries AS entry WHERE entry.domain = p_domain AND entry.kind = v_item->>'kind' AND entry.placeless = v_item->>'placeless'
        AND entry.holds_until > pg_catalog.clock_timestamp() AND entry.key IN (SELECT pg_catalog.jsonb_array_elements_text(p_keys))
        AND NOT public.clearing_ended(entry.domain, entry.kind, entry.lookup, entry.placeless, entry.signed_at)));
    IF (v_back IS NOT NULL AND (v_signed_at <= v_back OR (v_item->>'agent')::BOOLEAN OR p_agent))
      OR (NOT p_again
        -- It was put in again after that, or it clears now and is only renewed.
        AND NOT (v_found AND (v_row.signed_at > GREATEST(v_own, v_ended) OR (v_row.holds_until > pg_catalog.clock_timestamp() AND v_row.key IN (SELECT pg_catalog.jsonb_array_elements_text(p_keys))
          AND NOT public.clearing_ended(p_domain, v_row.kind, v_row.lookup, v_row.placeless, v_row.signed_at))))
        -- Or the order was put in again after that, and only its ZIP changes to a new one.
        AND (v_own IS NOT NULL OR v_ended IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pg_catalog.jsonb_array_elements(p_take_backs) AS gone JOIN public.clearing_entries AS entry
          ON entry.domain = p_domain AND entry.kind = gone.value->>'kind' AND entry.lookup = gone.value->>'lookup'
          WHERE entry.placeless = v_item->>'placeless' AND entry.signed_at > v_ended))) THEN
      v_skipped := v_skipped || v_at;
    END IF;
  END LOOP;
  IF pg_catalog.cardinality(v_skipped) > 0 THEN PERFORM public.clearing_audit('clearing.left_out', p_domain, pg_catalog.jsonb_build_object('left_out', pg_catalog.cardinality(v_skipped), 'agent', p_agent)); END IF;
  -- When something is replaced it is all or nothing, so no order loses its old
  -- version without getting the new one. The caller sends the rest again.
  IF v_replaces AND pg_catalog.cardinality(v_skipped) > 0 THEN
    RETURN pg_catalog.jsonb_build_object('kept', 0, 'already', 0, 'taken_back', pg_catalog.to_jsonb(v_skipped), 'ended', 0, 'still', 0);
  END IF;
  IF v_replaces THEN v_gone := public.clearing_take_back(p_domain, p_key, p_take_backs); END IF;

  FOR v_item, v_at IN SELECT value, ordinality - 1 FROM pg_catalog.jsonb_array_elements(p_entries) WITH ORDINALITY ORDER BY ordinality LOOP
    CONTINUE WHEN v_at = ANY (v_skipped);
    v_signed_at := (v_item->>'signed_at')::TIMESTAMPTZ;
    v_agent := (v_item->>'agent')::BOOLEAN;
    SELECT pg_catalog.max(at) INTO v_back FROM public.clearing_take_backs
     WHERE domain = p_domain AND kind = v_item->>'kind' AND lookup IN (v_item->>'lookup', v_item->>'placeless') AND (lookup = v_item->>'lookup' OR NOT replaced);
    -- So that we can say since when we know the key that signed it.
    INSERT INTO public.clearing_member_keys (domain, key) VALUES (p_domain, v_item->>'key') ON CONFLICT (domain, key) DO NOTHING;
    SELECT * INTO v_row FROM public.clearing_entries WHERE domain = p_domain AND kind = v_item->>'kind' AND lookup = v_item->>'lookup';
    v_found := FOUND;
    IF NOT v_found THEN
      INSERT INTO public.clearing_entries (domain, kind, lookup, placeless, signed, key, agent, signed_at, holds_until, note)
      VALUES (p_domain, v_item->>'kind', v_item->>'lookup', v_item->>'placeless', v_item->>'signed', v_item->>'key', v_agent, v_signed_at, (v_item->>'holds_until')::TIMESTAMPTZ, v_item->>'note');
      v_kept := v_kept + 1;
      CONTINUE;
    END IF;
    -- A row stands in the way only while it holds: signed by the same key and no
    -- older, or a person's row in the way of an agent's. A person's entry takes
    -- the place of an agent's, however that one is dated.
    IF v_row.holds_until > pg_catalog.clock_timestamp() AND v_row.key IN (SELECT pg_catalog.jsonb_array_elements_text(p_keys))
      AND NOT public.clearing_ended(p_domain, v_row.kind, v_row.lookup, v_row.placeless, v_row.signed_at)
      AND ((v_row.key = v_item->>'key' AND v_signed_at <= v_row.signed_at)
        OR (v_agent AND NOT v_row.agent)
        OR (p_agent AND v_row.key <> p_key)) THEN
      v_already := v_already + 1;
      CONTINUE;
    END IF;
    UPDATE public.clearing_entries SET signed = v_item->>'signed', placeless = v_item->>'placeless', key = v_item->>'key', agent = v_agent, signed_at = v_signed_at,
      holds_until = (v_item->>'holds_until')::TIMESTAMPTZ, note = v_item->>'note',
      put_in = CASE WHEN v_back >= v_row.signed_at OR (v_row.agent AND NOT v_agent) THEN pg_catalog.clock_timestamp() ELSE v_row.put_in END
     WHERE id = v_row.id;
    v_kept := v_kept + 1;
  END LOOP;

  v_plan := public.clearing_plan(p_domain);
  v_most := CASE WHEN v_plan <> 'free' THEN 100000 ELSE NULL END;
  SELECT * INTO v_after FROM public.clearing_open(p_domain, p_keys);
  -- Only what grows is refused, so a company over its limit can still renew and replace.
  IF (v_after.orders > v_before.orders AND v_after.orders > COALESCE(v_most, 25)) OR (v_after.accounts > v_before.accounts AND v_after.accounts > COALESCE(v_most, 5)) THEN
    RAISE EXCEPTION 'plan_full' USING ERRCODE = 'P0001';
  END IF;
  IF v_kept > 0 THEN PERFORM public.clearing_audit('clearing.kept', p_domain, pg_catalog.jsonb_build_object('kept', v_kept, 'agent', p_agent)); END IF;
  RETURN pg_catalog.jsonb_build_object('kept', v_kept, 'already', v_already, 'taken_back', pg_catalog.to_jsonb(v_skipped)) || v_gone;
END;
$function$;

-- Newest first, one more than a page so the caller sees whether there is another.
-- Old key lines are public, so whoever takes over a web address could show one
-- again beside their own. A key therefore gets only what it signed itself, and
-- what came in after it first signed in here.
CREATE OR REPLACE FUNCTION public.clearing_list(p_domain TEXT, p_after UUID, p_key TEXT)
RETURNS JSONB LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_rows JSONB;
  v_from TIMESTAMPTZ := (SELECT first_seen FROM public.clearing_member_keys WHERE domain = p_domain AND key = p_key);
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.clearing_members WHERE domain = p_domain) THEN RAISE EXCEPTION 'not_joined' USING ERRCODE = 'P0001'; END IF;
  SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.to_jsonb(page) ORDER BY page.created_at DESC, page.id DESC), '[]'::JSONB) INTO v_rows FROM (
    SELECT id, kind, signed, note, key, signed_at, holds_until,
      (SELECT pg_catalog.max(back.at) FROM public.clearing_take_backs AS back WHERE back.domain = entry.domain AND back.kind = entry.kind AND back.lookup IN (entry.lookup, entry.placeless) AND (back.lookup = entry.lookup OR NOT back.replaced) AND back.at >= entry.signed_at) AS taken_back_at,
      checks, last_checked_at, created_at FROM public.clearing_entries AS entry
     WHERE domain = p_domain AND (key = p_key OR put_in >= v_from) AND (p_after IS NULL OR (created_at, id) < (SELECT created_at, id FROM public.clearing_entries WHERE domain = p_domain AND id = p_after))
     ORDER BY created_at DESC, id DESC LIMIT 201) AS page;
  RETURN v_rows;
END;
$function$;

-- The caller has checked each take-back against the domain's DNS. It ends what
-- was signed until it was signed, also what only comes in later. "still" is how
-- many of these hold all the same, signed after the take-back. Both counts are of
-- what this key may see (see clearing_list), or a new key could guess old orders.
CREATE OR REPLACE FUNCTION public.clearing_take_back(p_domain TEXT, p_key TEXT, p_items JSONB)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_from TIMESTAMPTZ := (SELECT first_seen FROM public.clearing_member_keys WHERE domain = p_domain AND key = p_key);
  v_held UUID[];
  v_still INTEGER;
BEGIN
  IF pg_catalog.jsonb_typeof(p_items) <> 'array' OR pg_catalog.jsonb_array_length(p_items) NOT BETWEEN 1 AND 200 THEN
    RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001';
  END IF;
  PERFORM 1 FROM public.clearing_members WHERE domain = p_domain FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'not_joined' USING ERRCODE = 'P0001'; END IF;
  SELECT pg_catalog.array_agg(DISTINCT entry.id) INTO v_held
    FROM pg_catalog.jsonb_array_elements(p_items) AS item
    JOIN LATERAL (SELECT * FROM public.clearing_entries WHERE domain = p_domain AND kind = item.value->>'kind' AND lookup = item.value->>'lookup'
      UNION ALL SELECT * FROM public.clearing_entries WHERE domain = p_domain AND kind = item.value->>'kind' AND placeless = item.value->>'lookup' AND NOT (item.value->>'replaced')::BOOLEAN) AS entry ON TRUE
   WHERE (entry.key = p_key OR entry.put_in >= v_from) AND entry.holds_until > pg_catalog.clock_timestamp()
     AND NOT public.clearing_ended(entry.domain, entry.kind, entry.lookup, entry.placeless, entry.signed_at);
  -- The latest of its kind wins, also when one call names it twice.
  INSERT INTO public.clearing_take_backs AS back (domain, kind, lookup, signed, at, placeless, replaced)
  SELECT DISTINCT ON (item.value->>'kind', item.value->>'lookup', (item.value->>'replaced')::BOOLEAN) p_domain, item.value->>'kind', item.value->>'lookup', item.value->>'signed', (item.value->>'at')::TIMESTAMPTZ,
      COALESCE((SELECT entry.placeless FROM public.clearing_entries AS entry WHERE entry.domain = p_domain AND entry.kind = item.value->>'kind' AND entry.lookup = item.value->>'lookup'), item.value->>'lookup'),
      (item.value->>'replaced')::BOOLEAN
    FROM pg_catalog.jsonb_array_elements(p_items) AS item
   ORDER BY item.value->>'kind', item.value->>'lookup', (item.value->>'replaced')::BOOLEAN, (item.value->>'at')::TIMESTAMPTZ DESC
  ON CONFLICT (domain, kind, lookup, replaced) DO UPDATE SET signed = CASE WHEN EXCLUDED.at > back.at THEN EXCLUDED.signed ELSE back.signed END,
    at = GREATEST(back.at, EXCLUDED.at),
    placeless = CASE WHEN back.placeless = back.lookup THEN EXCLUDED.placeless ELSE back.placeless END;
  SELECT pg_catalog.count(*) INTO v_still FROM public.clearing_entries AS entry
   WHERE entry.id = ANY (v_held) AND NOT public.clearing_ended(entry.domain, entry.kind, entry.lookup, entry.placeless, entry.signed_at);
  PERFORM public.clearing_audit('clearing.taken_back', p_domain, pg_catalog.jsonb_build_object('ended', COALESCE(pg_catalog.cardinality(v_held), 0) - v_still));
  RETURN pg_catalog.jsonb_build_object('ended', COALESCE(pg_catalog.cardinality(v_held), 0) - v_still, 'still', v_still);
END;
$function$;

-- What we hold for these lookups, also what was taken back or ran out in the last
-- 400 days, and every take-back for them.
CREATE OR REPLACE FUNCTION public.clearing_find(p_domain TEXT, p_kind TEXT, p_lookups JSONB)
RETURNS JSONB LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  WITH asked AS (SELECT value AS lookup FROM pg_catalog.jsonb_array_elements_text(p_lookups) LIMIT 2)
  SELECT pg_catalog.jsonb_build_object(
    'entries', COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
        'id', entry.id, 'signed', entry.signed, 'put_in', entry.put_in,
        'key_since', (SELECT first_seen FROM public.clearing_member_keys AS known WHERE known.domain = entry.domain AND known.key = entry.key),
        'taken_back', (SELECT back.signed FROM public.clearing_take_backs AS back WHERE back.domain = entry.domain AND back.kind = entry.kind AND back.lookup = entry.lookup AND back.at >= entry.signed_at ORDER BY back.at DESC LIMIT 1)
      ) ORDER BY entry.signed_at DESC)
      FROM public.clearing_entries AS entry
     WHERE entry.domain = p_domain AND entry.kind = p_kind AND entry.holds_until > pg_catalog.clock_timestamp() - INTERVAL '400 days'
       AND entry.lookup IN (SELECT lookup FROM asked)), '[]'::JSONB),
    'take_backs', COALESCE((SELECT pg_catalog.jsonb_agg(signed ORDER BY at DESC) FROM public.clearing_take_backs
      WHERE domain = p_domain AND kind = p_kind AND lookup IN (SELECT lookup FROM asked)), '[]'::JSONB));
$function$;

-- One question about one company, and the entries it was answered with. At most
-- 10,000 web addresses of companies that are not here are counted in a day.
CREATE OR REPLACE FUNCTION public.clearing_count(p_domain TEXT, p_kind TEXT, p_cleared BOOLEAN, p_ids JSONB)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_day DATE := (pg_catalog.clock_timestamp() AT TIME ZONE 'UTC')::DATE;
  v_outsider BOOLEAN := NOT EXISTS (SELECT 1 FROM public.clearing_members WHERE domain = p_domain);
  v_domains INTEGER;
BEGIN
  UPDATE public.clearing_entries SET checks = checks + 1, last_checked_at = pg_catalog.clock_timestamp()
   WHERE domain = p_domain AND holds_until > pg_catalog.clock_timestamp() AND id IN (SELECT value::UUID FROM pg_catalog.jsonb_array_elements_text(p_ids));
  IF v_outsider AND NOT EXISTS (SELECT 1 FROM public.clearing_days WHERE domain = p_domain AND day = v_day) THEN
    INSERT INTO public.clearing_outsider_days AS counted (day, domains) VALUES (v_day, 1)
    ON CONFLICT (day) DO UPDATE SET domains = counted.domains + 1 WHERE counted.domains < 10000
    RETURNING domains INTO v_domains;
    IF NOT FOUND THEN RETURN; END IF;
    IF v_domains = 1 THEN
      DELETE FROM public.clearing_days WHERE outsider AND day < v_day - 60;
      DELETE FROM public.clearing_outsider_days WHERE day < v_day - 60;
    END IF;
  END IF;
  INSERT INTO public.clearing_days AS counted (domain, day, kind, cleared, refused, outsider)
  VALUES (p_domain, v_day, p_kind, p_cleared::INTEGER, (NOT p_cleared)::INTEGER, v_outsider)
  ON CONFLICT (domain, day, kind) DO UPDATE SET cleared = counted.cleared + EXCLUDED.cleared, refused = counted.refused + EXCLUDED.refused, outsider = EXCLUDED.outsider;
END;
$function$;

-- Counts and reports for one key: reports and days only from when it first
-- signed in here (see clearing_list). "earlier" is how many entries that hold it
-- is not shown.
CREATE OR REPLACE FUNCTION public.clearing_desk(p_domain TEXT, p_key TEXT, p_keys JSONB)
RETURNS JSONB LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_member public.clearing_members%ROWTYPE;
  v_plan TEXT := public.clearing_plan(p_domain);
  v_from TIMESTAMPTZ := (SELECT first_seen FROM public.clearing_member_keys WHERE domain = p_domain AND key = p_key);
BEGIN
  SELECT * INTO v_member FROM public.clearing_members WHERE domain = p_domain;
  IF NOT FOUND THEN RAISE EXCEPTION 'not_joined' USING ERRCODE = 'P0001'; END IF;
  RETURN pg_catalog.jsonb_build_object(
    'since', v_member.since, 'plan', v_plan, 'plan_until', v_member.plan_until,
    'live', (SELECT pg_catalog.jsonb_build_object('order', orders, 'account', accounts) FROM public.clearing_open(p_domain, p_keys)),
    'earlier', (SELECT pg_catalog.count(*) FROM public.clearing_entries
      WHERE domain = p_domain AND key IN (SELECT pg_catalog.jsonb_array_elements_text(p_keys)) AND holds_until > pg_catalog.clock_timestamp() AND NOT public.clearing_ended(domain, kind, lookup, placeless, signed_at) AND NOT COALESCE(key = p_key OR put_in >= v_from, FALSE)),
    -- The desk reads a long list in parts, so it is told how many orders run out soon.
    'ending', (SELECT pg_catalog.count(*) FROM public.clearing_entries
      WHERE domain = p_domain AND kind = 'order' AND holds_until > pg_catalog.clock_timestamp() AND holds_until < pg_catalog.clock_timestamp() + INTERVAL '7 days'
        AND key IN (SELECT pg_catalog.jsonb_array_elements_text(p_keys)) AND (key = p_key OR put_in >= v_from) AND NOT public.clearing_ended(domain, kind, lookup, placeless, signed_at)),
    'keys', COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('key', key, 'first_seen', first_seen) ORDER BY first_seen, key)
      FROM public.clearing_member_keys WHERE domain = p_domain), '[]'::JSONB),
    'days', COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('day', day, 'kind', kind, 'cleared', cleared, 'refused', refused) ORDER BY day DESC, kind DESC)
      FROM public.clearing_days WHERE domain = p_domain AND day > (pg_catalog.clock_timestamp() AT TIME ZONE 'UTC')::DATE - 30 AND day >= (v_from AT TIME ZONE 'UTC')::DATE), '[]'::JSONB),
    -- Unseen ones are picked first, so none is pushed out of sight by newer ones.
    'reports', COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.to_jsonb(listed) ORDER BY listed.at DESC) FROM (
      SELECT id, at, kind, what, contact, seen_at IS NOT NULL AS seen FROM public.clearing_reports
       WHERE domain = p_domain AND at > pg_catalog.clock_timestamp() - INTERVAL '180 days' AND at >= v_from
       ORDER BY (seen_at IS NULL) DESC, at DESC LIMIT 200) AS listed), '[]'::JSONB));
END;
$function$;

CREATE OR REPLACE FUNCTION public.clearing_report(p_domain TEXT, p_kind TEXT, p_what TEXT, p_contact TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  PERFORM 1 FROM public.clearing_members WHERE domain = p_domain FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'not_here' USING ERRCODE = 'P0001'; END IF;
  DELETE FROM public.clearing_reports WHERE domain = p_domain AND at < pg_catalog.clock_timestamp() - INTERVAL '180 days';
  IF (SELECT pg_catalog.count(*) FROM public.clearing_reports WHERE domain = p_domain AND seen_at IS NULL) >= 200 THEN
    RAISE EXCEPTION 'too_many_reports' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO public.clearing_reports (domain, kind, what, contact) VALUES (p_domain, p_kind, p_what, p_contact);
END;
$function$;

CREATE OR REPLACE FUNCTION public.clearing_reports_seen(p_domain TEXT, p_ids JSONB)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_seen INTEGER;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.clearing_members WHERE domain = p_domain) THEN RAISE EXCEPTION 'not_joined' USING ERRCODE = 'P0001'; END IF;
  UPDATE public.clearing_reports SET seen_at = pg_catalog.clock_timestamp()
   WHERE domain = p_domain AND seen_at IS NULL AND id IN (SELECT value::UUID FROM pg_catalog.jsonb_array_elements_text(p_ids));
  GET DIAGNOSTICS v_seen = ROW_COUNT;
  RETURN pg_catalog.jsonb_build_object('seen', v_seen);
END;
$function$;

-- The caller has checked that the payment provider sent this.
CREATE OR REPLACE FUNCTION public.clearing_paid(p_subscription TEXT, p_domain TEXT, p_customer TEXT)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  INSERT INTO public.clearing_subscriptions AS paid (id, domain, customer) VALUES (p_subscription, p_domain, p_customer)
  ON CONFLICT (id) DO UPDATE SET domain = COALESCE(paid.domain, EXCLUDED.domain), customer = COALESCE(paid.customer, EXCLUDED.customer);
  PERFORM public.clearing_audit('clearing.paid', p_domain, pg_catalog.jsonb_build_object('subscription', p_subscription));
  RETURN pg_catalog.jsonb_build_object('member', EXISTS (SELECT 1 FROM public.clearing_members WHERE domain = p_domain));
END;
$function$;

-- The provider may send news out of order. Older news than we have changes
-- nothing, except that ended is for good. Of two in the same second, off wins.
CREATE OR REPLACE FUNCTION public.clearing_payment_state(p_subscription TEXT, p_state TEXT, p_at BIGINT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  IF p_state NOT IN ('ended', 'paused', 'active') THEN RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001'; END IF;
  INSERT INTO public.clearing_subscriptions AS paid (id, paused, ended_at, event_at)
  VALUES (p_subscription, p_state = 'paused', CASE p_state WHEN 'ended' THEN pg_catalog.clock_timestamp() END, p_at)
  ON CONFLICT (id) DO UPDATE SET paused = CASE p_state WHEN 'ended' THEN paid.paused ELSE EXCLUDED.paused END,
    ended_at = COALESCE(paid.ended_at, EXCLUDED.ended_at), event_at = GREATEST(paid.event_at, EXCLUDED.event_at)
    WHERE p_state = 'ended' OR EXCLUDED.event_at > paid.event_at OR (EXCLUDED.event_at = paid.event_at AND p_state = 'paused');
END;
$function$;

REVOKE ALL ON FUNCTION public.clearing_audit(TEXT, TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.clearing_plan(TEXT) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.clearing_ended(TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.clearing_open(TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.clearing_any(TEXT, TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.clearing_join(TEXT, JSONB, JSONB, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_join(TEXT, JSONB, JSONB, TEXT, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_badge(TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_badge(TEXT, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_arrive(TEXT, TEXT, JSONB, BOOLEAN) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_arrive(TEXT, TEXT, JSONB, BOOLEAN) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_company(TEXT, TEXT, JSONB, JSONB, JSONB, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_company(TEXT, TEXT, JSONB, JSONB, JSONB, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_keep(TEXT, TEXT, BOOLEAN, JSONB, JSONB, BOOLEAN, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_keep(TEXT, TEXT, BOOLEAN, JSONB, JSONB, BOOLEAN, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_list(TEXT, UUID, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_list(TEXT, UUID, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_take_back(TEXT, TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_take_back(TEXT, TEXT, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_find(TEXT, TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_find(TEXT, TEXT, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_count(TEXT, TEXT, BOOLEAN, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_count(TEXT, TEXT, BOOLEAN, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_desk(TEXT, TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_desk(TEXT, TEXT, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_report(TEXT, TEXT, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_report(TEXT, TEXT, TEXT, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_reports_seen(TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_reports_seen(TEXT, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_paid(TEXT, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_paid(TEXT, TEXT, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.clearing_payment_state(TEXT, TEXT, BIGINT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.clearing_payment_state(TEXT, TEXT, BIGINT) TO service_role;
