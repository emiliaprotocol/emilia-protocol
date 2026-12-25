-- SPDX-License-Identifier: Apache-2.0
-- Storage for the hosted standing service: companies that have proved a web
-- domain, their read-only directory connections, the people and agents who can
-- act for them, and the links through which one other company may ask.
--
-- The application role can read these tables and nothing more. Every change goes
-- through a function below, which checks it and writes the audit event in the
-- same transaction. A refusal is raised with a stable code as its message.

CREATE TABLE IF NOT EXISTS public.company_accounts (
  organization_id TEXT PRIMARY KEY,
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  domain TEXT NOT NULL CHECK (domain = lower(domain) AND length(domain) BETWEEN 4 AND 253),
  -- SHA-256 of the DNS proof. One proof opens one account.
  proof_hash TEXT NOT NULL UNIQUE,
  verified_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Not unique. Whoever controls a domain later gets a new account, never this one.
CREATE INDEX IF NOT EXISTS idx_company_accounts_domain ON public.company_accounts (domain);

CREATE TABLE IF NOT EXISTS public.company_directories (
  directory_id UUID PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES public.company_accounts (organization_id),
  provider TEXT NOT NULL CHECK (provider IN ('okta', 'entra')),
  -- Sealed private key used only for this connection. The company's directory
  -- trusts this connection's own key address, so no other account can borrow it.
  signing_key TEXT NOT NULL CHECK (signing_key LIKE 'epenc:v1:%'),
  public_jwk JSONB NOT NULL CHECK (NOT public_jwk ?| ARRAY['d', 'p', 'q', 'dp', 'dq', 'qi']),
  -- Which directory it is. The company names the same one in its own DNS, and
  -- the service checks that at every question.
  host TEXT NOT NULL,
  client_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  connected_at TIMESTAMPTZ,
  CHECK (connected_at IS NULL OR client_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_company_directories_organization ON public.company_directories (organization_id);

CREATE TABLE IF NOT EXISTS public.company_people (
  organization_id TEXT NOT NULL REFERENCES public.company_accounts (organization_id),
  subject_ref TEXT NOT NULL CHECK (subject_ref = lower(subject_ref)),
  directory_id UUID NOT NULL REFERENCES public.company_directories (directory_id),
  -- The directory's permanent identifier. An email address can be given to
  -- somebody else later; this cannot.
  directory_user_id TEXT NOT NULL,
  display_name TEXT NOT NULL,
  PRIMARY KEY (organization_id, subject_ref)
);

CREATE TABLE IF NOT EXISTS public.company_links (
  link_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash TEXT NOT NULL UNIQUE,
  organization_id TEXT NOT NULL REFERENCES public.company_accounts (organization_id),
  authority_id UUID NOT NULL REFERENCES public.authorities (authority_id),
  action_type TEXT NOT NULL,
  -- What the asking company was told when it accepted.
  supplier_domain TEXT NOT NULL,
  person_name TEXT,
  person_email TEXT,
  asker_domain TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  accepted_at TIMESTAMPTZ,
  audience TEXT REFERENCES public.company_accounts (organization_id),
  handle_hash TEXT UNIQUE,
  subject TEXT,
  actor TEXT,
  ended_at TIMESTAMPTZ,
  ended_by TEXT REFERENCES public.company_accounts (organization_id),
  CHECK ((ended_at IS NULL) = (ended_by IS NULL)),
  CHECK ((accepted_at IS NULL) = (audience IS NULL)
     AND (accepted_at IS NULL) = (handle_hash IS NULL)
     AND (accepted_at IS NULL) = (subject IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_company_links_organization ON public.company_links (organization_id);
CREATE INDEX IF NOT EXISTS idx_company_links_audience ON public.company_links (audience);

ALTER TABLE public.company_accounts ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.company_accounts;
CREATE POLICY service_role_read ON public.company_accounts FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.company_accounts FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.company_accounts TO service_role;

ALTER TABLE public.company_directories ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.company_directories;
CREATE POLICY service_role_read ON public.company_directories FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.company_directories FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.company_directories TO service_role;

ALTER TABLE public.company_people ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.company_people;
CREATE POLICY service_role_read ON public.company_people FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.company_people FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.company_people TO service_role;

ALTER TABLE public.company_links ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_role_read ON public.company_links;
CREATE POLICY service_role_read ON public.company_links FOR SELECT TO service_role USING (true);
REVOKE ALL ON public.company_links FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON public.company_links TO service_role;

CREATE OR REPLACE FUNCTION public.company_audit(
  p_event TEXT, p_organization_id TEXT, p_target_type TEXT, p_target_id TEXT, p_detail JSONB
) RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $function$
  INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, before_state, after_state)
  VALUES (p_event, p_organization_id, 'principal', p_target_type, p_target_id, pg_catalog.split_part(p_event, '.', 3), NULL,
          p_detail || pg_catalog.jsonb_build_object('organization_id', p_organization_id));
$function$;

-- The caller has already found the proof in the domain's DNS.
CREATE OR REPLACE FUNCTION public.open_company_account(
  p_organization_id TEXT, p_name TEXT, p_domain TEXT, p_proof_hash TEXT, p_key_hash TEXT, p_key_prefix TEXT
) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_entity_id UUID;
BEGIN
  IF p_organization_id !~ '^@org:[0-9a-f-]{36}$' OR p_proof_hash !~ '^[0-9a-f]{64}$' OR p_key_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO public.company_accounts (organization_id, name, domain, proof_hash)
  VALUES (p_organization_id, pg_catalog.btrim(p_name), p_domain, p_proof_hash)
  ON CONFLICT (proof_hash) DO NOTHING;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'proof_already_used' USING ERRCODE = 'P0001';
  END IF;
  -- Entities can be searched by anyone, so the entity does not name the company.
  INSERT INTO public.entities (entity_id, organization_id, owner_id, display_name, entity_type, description)
  VALUES ('company-' || pg_catalog.substr(p_organization_id, 6), p_organization_id, 'ep_owner_' || pg_catalog.gen_random_uuid()::TEXT,
          'Company account', 'service_provider', 'Company account')
  RETURNING id INTO v_entity_id;
  INSERT INTO public.api_keys (entity_id, key_hash, key_prefix, label, permissions)
  VALUES (v_entity_id, p_key_hash, p_key_prefix, 'Company key', '["company.manage", "company.ask"]'::JSONB);
  PERFORM public.company_audit('company.account.opened', p_organization_id, 'company', p_domain, '{}'::JSONB);
END;
$function$;

-- Which keys are in use, without the keys.
CREATE OR REPLACE FUNCTION public.company_keys(p_organization_id TEXT)
RETURNS JSONB LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $function$
  SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
           'kind', CASE held.label WHEN 'Company key' THEN 'company' ELSE 'payment_system' END, 'created_at', held.created_at)), '[]'::JSONB)
    FROM public.api_keys AS held
    JOIN public.entities AS entity ON entity.id = held.entity_id
   WHERE entity.entity_id = 'company-' || pg_catalog.substr(p_organization_id, 6)
     AND held.label IN ('Company key', 'Payment system key') AND held.revoked_at IS NULL;
$function$;

-- A new key of one kind, which ends the previous key of that kind. The key for a
-- payment system can ask and nothing else.
CREATE OR REPLACE FUNCTION public.replace_company_key(p_organization_id TEXT, p_kind TEXT, p_key_hash TEXT, p_key_prefix TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_entity_id UUID;
  v_label TEXT := CASE p_kind WHEN 'company' THEN 'Company key' WHEN 'payment_system' THEN 'Payment system key' END;
BEGIN
  IF v_label IS NULL OR p_key_hash !~ '^[0-9a-f]{64}$' THEN RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001'; END IF;
  PERFORM 1 FROM public.company_accounts WHERE organization_id = p_organization_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'company_not_found' USING ERRCODE = 'P0001'; END IF;
  SELECT id INTO STRICT v_entity_id FROM public.entities WHERE entity_id = 'company-' || pg_catalog.substr(p_organization_id, 6);
  UPDATE public.api_keys SET revoked_at = pg_catalog.clock_timestamp()
   WHERE entity_id = v_entity_id AND label = v_label AND revoked_at IS NULL;
  INSERT INTO public.api_keys (entity_id, key_hash, key_prefix, label, permissions)
  VALUES (v_entity_id, p_key_hash, p_key_prefix, v_label,
          CASE p_kind WHEN 'company' THEN '["company.manage", "company.ask"]' ELSE '["company.ask"]' END::JSONB);
  PERFORM public.company_audit('company.key.replaced', p_organization_id, 'key', p_key_prefix, pg_catalog.jsonb_build_object('kind', p_kind));
END;
$function$;

CREATE OR REPLACE FUNCTION public.add_company_directory(
  p_organization_id TEXT, p_directory_id UUID, p_provider TEXT, p_host TEXT, p_signing_key TEXT, p_public_jwk JSONB
) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  PERFORM 1 FROM public.company_accounts WHERE organization_id = p_organization_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'company_not_found' USING ERRCODE = 'P0001'; END IF;
  IF (SELECT pg_catalog.count(*) FROM public.company_directories WHERE organization_id = p_organization_id) >= 20 THEN
    RAISE EXCEPTION 'too_many_directories' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO public.company_directories (directory_id, organization_id, provider, host, signing_key, public_jwk)
  VALUES (p_directory_id, p_organization_id, p_provider, p_host, p_signing_key, p_public_jwk);
  PERFORM public.company_audit('company.directory.added', p_organization_id, 'directory', p_directory_id::TEXT,
    pg_catalog.jsonb_build_object('provider', p_provider, 'host', p_host));
END;
$function$;

-- Set once. Pointing a connection at another directory would silently change
-- who vouches for people already named, so that takes a new connection.
CREATE OR REPLACE FUNCTION public.connect_company_directory(
  p_organization_id TEXT, p_directory_id UUID, p_client_id TEXT
) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  UPDATE public.company_directories
     SET client_id = p_client_id, connected_at = pg_catalog.clock_timestamp()
   WHERE directory_id = p_directory_id AND organization_id = p_organization_id AND connected_at IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'directory_not_waiting' USING ERRCODE = 'P0001'; END IF;
  PERFORM public.company_audit('company.directory.connected', p_organization_id, 'directory', p_directory_id::TEXT,
    pg_catalog.jsonb_build_object('client_id', p_client_id));
END;
$function$;

-- The caller has just seen this person enabled in the company's own directory.
CREATE OR REPLACE FUNCTION public.grant_company_authority(
  p_organization_id TEXT, p_directory_id UUID, p_directory_user_id TEXT, p_subject_ref TEXT,
  p_display_name TEXT, p_action_type TEXT, p_valid_to TIMESTAMPTZ
) RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_domain TEXT;
  v_known public.company_people%ROWTYPE;
  v_authority_id UUID := pg_catalog.gen_random_uuid();
BEGIN
  SELECT domain INTO v_domain FROM public.company_accounts WHERE organization_id = p_organization_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'company_not_found' USING ERRCODE = 'P0001'; END IF;
  IF NOT EXISTS (SELECT 1 FROM public.company_directories
                  WHERE directory_id = p_directory_id AND organization_id = p_organization_id AND connected_at IS NOT NULL) THEN
    RAISE EXCEPTION 'directory_not_connected' USING ERRCODE = 'P0001';
  END IF;
  IF pg_catalog.split_part(p_subject_ref, '@', 2) IS DISTINCT FROM v_domain OR pg_catalog.split_part(p_subject_ref, '@', 1) = '' THEN
    RAISE EXCEPTION 'person_outside_domain' USING ERRCODE = 'P0001';
  END IF;
  IF p_action_type !~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,4}$' OR COALESCE(p_directory_user_id, '') = ''
     OR p_valid_to IS NULL OR p_valid_to <= pg_catalog.now() OR p_valid_to > pg_catalog.now() + INTERVAL '366 days' THEN
    RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001';
  END IF;

  SELECT * INTO v_known FROM public.company_people
   WHERE organization_id = p_organization_id AND subject_ref = p_subject_ref;
  IF FOUND AND (v_known.directory_id, v_known.directory_user_id) IS DISTINCT FROM (p_directory_id, p_directory_user_id) THEN
    -- The address now belongs to somebody else, or is vouched for by another
    -- directory. The earlier person's authority does not carry over.
    UPDATE public.authorities SET status = 'revoked', revoked_at = COALESCE(revoked_at, pg_catalog.clock_timestamp())
     WHERE organization_id = p_organization_id AND subject_type = 'human_approver'
       AND subject_ref = p_subject_ref AND status = 'active';
  ELSIF EXISTS (SELECT 1 FROM public.authorities
                 WHERE organization_id = p_organization_id AND subject_type = 'human_approver' AND subject_ref = p_subject_ref
                   AND role = 'company_representative' AND status = 'active' AND valid_to > pg_catalog.now()
                   AND p_action_type = ANY (action_scopes)) THEN
    RAISE EXCEPTION 'already_granted' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO public.company_people (organization_id, subject_ref, directory_id, directory_user_id, display_name)
  VALUES (p_organization_id, p_subject_ref, p_directory_id, p_directory_user_id, p_display_name)
  ON CONFLICT (organization_id, subject_ref) DO UPDATE
     SET directory_id = EXCLUDED.directory_id, directory_user_id = EXCLUDED.directory_user_id, display_name = EXCLUDED.display_name;

  -- This row is a permission, not a credential. It has no key of its own.
  INSERT INTO public.authorities (authority_id, key_id, public_key, algorithm, role, status, valid_from, valid_to,
    organization_id, subject_type, subject_ref, assurance_class, action_scopes)
  VALUES (v_authority_id, 'company:' || v_authority_id::TEXT, 'none', 'none', 'company_representative', 'active', pg_catalog.now(), p_valid_to,
    p_organization_id, 'human_approver', p_subject_ref, 'C', ARRAY[p_action_type]);
  PERFORM public.company_audit('company.authority.granted', p_organization_id, 'authority', v_authority_id::TEXT,
    pg_catalog.jsonb_build_object('subject_ref', p_subject_ref, 'directory_id', p_directory_id,
      'directory_user_id', p_directory_user_id, 'action_type', p_action_type, 'valid_to', p_valid_to));
  RETURN v_authority_id;
END;
$function$;

-- An agent's authority hangs from one person's and can never outlast it.
CREATE OR REPLACE FUNCTION public.grant_company_agent(
  p_organization_id TEXT, p_person_authority_id UUID, p_agent TEXT
) RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_person public.authorities%ROWTYPE;
  v_authority_id UUID := pg_catalog.gen_random_uuid();
BEGIN
  IF p_agent !~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$' THEN RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001'; END IF;
  SELECT * INTO v_person FROM public.authorities
   WHERE authority_id = p_person_authority_id AND organization_id = p_organization_id
     AND role = 'company_representative' AND status = 'active' AND valid_to > pg_catalog.now()
   FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'authority_not_active' USING ERRCODE = 'P0001'; END IF;
  INSERT INTO public.authorities (authority_id, key_id, public_key, algorithm, role, status, valid_from, valid_to,
    organization_id, subject_type, subject_ref, assurance_class, action_scopes, delegation_parent)
  VALUES (v_authority_id, 'company:' || v_authority_id::TEXT, 'none', 'none', 'company_agent', 'active', pg_catalog.now(), v_person.valid_to,
    p_organization_id, 'agent', p_agent, 'C', v_person.action_scopes, v_person.authority_id::TEXT);
  PERFORM public.company_audit('company.authority.delegated', p_organization_id, 'authority', v_authority_id::TEXT,
    pg_catalog.jsonb_build_object('agent', p_agent, 'person_authority_id', p_person_authority_id));
  RETURN v_authority_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.end_company_authority(p_organization_id TEXT, p_authority_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  UPDATE public.authorities SET status = 'revoked', revoked_at = COALESCE(revoked_at, pg_catalog.clock_timestamp())
   WHERE authority_id = p_authority_id AND organization_id = p_organization_id
     AND role IN ('company_representative', 'company_agent') AND status = 'active';
  IF NOT FOUND THEN RAISE EXCEPTION 'authority_not_active' USING ERRCODE = 'P0001'; END IF;
  PERFORM public.company_audit('company.authority.ended', p_organization_id, 'authority', p_authority_id::TEXT, '{}'::JSONB);
END;
$function$;

-- A link is addressed to one company, by the domain that company has proved.
CREATE OR REPLACE FUNCTION public.create_company_link(
  p_organization_id TEXT, p_authority_id UUID, p_asker_domain TEXT, p_token_hash TEXT, p_expires_at TIMESTAMPTZ
) RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_action_type TEXT;
  v_link_id UUID;
BEGIN
  IF p_token_hash !~ '^sha256:[0-9a-f]{64}$' OR p_expires_at <= pg_catalog.now()
     OR p_expires_at > pg_catalog.now() + INTERVAL '31 days' THEN
    RAISE EXCEPTION 'invalid_request' USING ERRCODE = 'P0001';
  END IF;
  SELECT action_scopes[1] INTO v_action_type FROM public.authorities
   WHERE authority_id = p_authority_id AND organization_id = p_organization_id
     AND role IN ('company_representative', 'company_agent') AND status = 'active' AND valid_to > pg_catalog.now();
  IF NOT FOUND THEN RAISE EXCEPTION 'authority_not_active' USING ERRCODE = 'P0001'; END IF;
  INSERT INTO public.company_links (token_hash, organization_id, authority_id, action_type, supplier_domain, asker_domain, expires_at)
  SELECT p_token_hash, p_organization_id, p_authority_id, v_action_type, account.domain, p_asker_domain, p_expires_at
    FROM public.company_accounts AS account WHERE account.organization_id = p_organization_id
  RETURNING link_id INTO v_link_id;
  PERFORM public.company_audit('company.link.created', p_organization_id, 'link', v_link_id::TEXT,
    pg_catalog.jsonb_build_object('authority_id', p_authority_id, 'asker_domain', p_asker_domain));
  RETURN v_link_id;
END;
$function$;

-- p_expected_domain is the supplier's domain in the asking company's own
-- records. The link must match it, so a look-alike company cannot slip in.
CREATE OR REPLACE FUNCTION public.accept_company_link(
  p_token_hash TEXT, p_audience TEXT, p_expected_domain TEXT, p_handle_hash TEXT, p_subject TEXT
) RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_asker public.company_accounts%ROWTYPE;
  v_company public.company_accounts%ROWTYPE;
  v_link public.company_links%ROWTYPE;
  v_authority public.authorities%ROWTYPE;
  v_person public.company_people%ROWTYPE;
BEGIN
  SELECT * INTO v_asker FROM public.company_accounts WHERE organization_id = p_audience FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'company_not_found' USING ERRCODE = 'P0001'; END IF;
  SELECT * INTO v_link FROM public.company_links WHERE token_hash = p_token_hash FOR UPDATE;
  -- The wrong company learns nothing, not even that the link exists.
  IF NOT FOUND OR v_link.asker_domain <> v_asker.domain OR v_link.organization_id = p_audience THEN
    RAISE EXCEPTION 'link_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF v_link.accepted_at IS NOT NULL OR v_link.ended_at IS NOT NULL OR v_link.expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'link_not_usable' USING ERRCODE = 'P0001';
  END IF;
  SELECT * INTO STRICT v_company FROM public.company_accounts WHERE organization_id = v_link.organization_id;
  IF v_company.domain <> p_expected_domain THEN
    RAISE EXCEPTION 'different_supplier' USING ERRCODE = 'P0001';
  END IF;
  -- The same domain under a new account can mean the domain changed hands. Only
  -- the asking company can put this aside, by ending the earlier link itself.
  IF EXISTS (SELECT 1 FROM public.company_links AS held
              WHERE held.audience = p_audience AND held.ended_by IS DISTINCT FROM p_audience
                AND held.supplier_domain = v_company.domain AND held.organization_id <> v_company.organization_id) THEN
    RAISE EXCEPTION 'supplier_account_changed' USING ERRCODE = 'P0001';
  END IF;

  SELECT * INTO v_authority FROM public.authorities
   WHERE authority_id = v_link.authority_id AND status = 'active' AND valid_to > pg_catalog.now();
  IF NOT FOUND THEN RAISE EXCEPTION 'authority_not_active' USING ERRCODE = 'P0001'; END IF;
  SELECT person.* INTO v_person
    FROM public.authorities AS held
    JOIN public.company_people AS person
      ON person.organization_id = held.organization_id AND person.subject_ref = held.subject_ref
   WHERE held.authority_id::TEXT = COALESCE(v_authority.delegation_parent, v_authority.authority_id::TEXT)
     AND held.status = 'active';
  IF NOT FOUND THEN RAISE EXCEPTION 'authority_not_active' USING ERRCODE = 'P0001'; END IF;

  UPDATE public.company_links
     SET accepted_at = pg_catalog.clock_timestamp(), audience = p_audience, handle_hash = p_handle_hash, subject = p_subject,
         person_name = v_person.display_name, person_email = v_person.subject_ref,
         actor = CASE WHEN v_authority.subject_type = 'agent' THEN v_authority.subject_ref END
   WHERE link_id = v_link.link_id;
  PERFORM public.company_audit('company.link.accepted', p_audience, 'link', v_link.link_id::TEXT,
    pg_catalog.jsonb_build_object('supplier_organization_id', v_company.organization_id));
  RETURN pg_catalog.jsonb_build_object(
    'link_id', v_link.link_id, 'action_type', v_link.action_type,
    'company', pg_catalog.jsonb_build_object('name', v_company.name, 'domain', v_company.domain, 'domain_verified_at', v_company.verified_at),
    'person', pg_catalog.jsonb_build_object('name', v_person.display_name, 'email', v_person.subject_ref),
    'agent', CASE WHEN v_authority.subject_type = 'agent' THEN v_authority.subject_ref END);
END;
$function$;

-- Either side can end a link. The asking company can also put aside one that the
-- supplier has already ended.
CREATE OR REPLACE FUNCTION public.end_company_link(p_organization_id TEXT, p_link_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
BEGIN
  UPDATE public.company_links SET ended_at = COALESCE(ended_at, pg_catalog.clock_timestamp()), ended_by = p_organization_id
   WHERE link_id = p_link_id AND ((organization_id = p_organization_id AND ended_at IS NULL)
      OR (audience = p_organization_id AND ended_by IS DISTINCT FROM audience));
  IF NOT FOUND THEN RAISE EXCEPTION 'link_not_found' USING ERRCODE = 'P0001'; END IF;
  PERFORM public.company_audit('company.link.ended', p_organization_id, 'link', p_link_id::TEXT, '{}'::JSONB);
END;
$function$;

-- company_audit is only for the functions above.
REVOKE ALL ON FUNCTION public.company_audit(TEXT, TEXT, TEXT, TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.open_company_account(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.open_company_account(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.company_keys(TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.company_keys(TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.replace_company_key(TEXT, TEXT, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.replace_company_key(TEXT, TEXT, TEXT, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.add_company_directory(TEXT, UUID, TEXT, TEXT, TEXT, JSONB) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.add_company_directory(TEXT, UUID, TEXT, TEXT, TEXT, JSONB) TO service_role;
REVOKE ALL ON FUNCTION public.connect_company_directory(TEXT, UUID, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.connect_company_directory(TEXT, UUID, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.grant_company_authority(TEXT, UUID, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.grant_company_authority(TEXT, UUID, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ) TO service_role;
REVOKE ALL ON FUNCTION public.grant_company_agent(TEXT, UUID, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.grant_company_agent(TEXT, UUID, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.end_company_authority(TEXT, UUID) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.end_company_authority(TEXT, UUID) TO service_role;
REVOKE ALL ON FUNCTION public.create_company_link(TEXT, UUID, TEXT, TEXT, TIMESTAMPTZ) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.create_company_link(TEXT, UUID, TEXT, TEXT, TIMESTAMPTZ) TO service_role;
REVOKE ALL ON FUNCTION public.accept_company_link(TEXT, TEXT, TEXT, TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.accept_company_link(TEXT, TEXT, TEXT, TEXT, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.end_company_link(TEXT, UUID) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.end_company_link(TEXT, UUID) TO service_role;
