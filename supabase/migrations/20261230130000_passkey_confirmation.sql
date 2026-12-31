-- SPDX-License-Identifier: Apache-2.0
-- What stands behind a new passkey, held by the database as well.
--
-- A key speaks for a company or an organization, and only a person's own passkey
-- speaks for that person. The service decides what has to confirm a new passkey,
-- checks the signature, and writes the outcome down before it stores the passkey
-- (lib/exchange/passkeys.ts, lib/approver-passkeys.ts). The database cannot check
-- a passkey's signature or look into DNS. It holds everything around that, for a
-- way in that forgets to ask.
--
-- The service works before this migration and after it. Nothing here changes a
-- function that the service of before calls in the exchange: the rule there has a
-- new name, and the service uses it once it exists.

SET LOCAL lock_timeout = '3s';

-- ---------------------------------------------------------------------------
-- The exchange: passkeys of a company's people
-- ---------------------------------------------------------------------------

-- A company ended this passkey, for example because it was lost. Until now that
-- was a note in the audit log alone, which the service reads with every passkey.
UPDATE public.company_passkeys AS passkey
   SET ended_at = note.ended_at
  FROM (
    SELECT target_id, actor_id, pg_catalog.min(created_at) AS ended_at
      FROM public.audit_events
     WHERE event_type = 'company.passkey.ended' AND target_type = 'passkey'
     GROUP BY target_id, actor_id
  ) AS note
 WHERE passkey.credential_id = note.target_id
   AND passkey.organization_id = note.actor_id
   AND passkey.ended_at IS NULL;

-- Does this passkey still stand behind what it approved? It does while it works.
-- It also does when its owner put the next one in its place with it, for as long
-- as that one stands. Ended in any other way, nobody can say who used it last.
CREATE OR REPLACE FUNCTION public.company_passkey_stands(p_credential_id TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_passkey public.company_passkeys%ROWTYPE;
  v_next public.company_passkeys%ROWTYPE;
  v_note JSONB;
BEGIN
  SELECT * INTO v_passkey FROM public.company_passkeys WHERE credential_id = p_credential_id;
  IF NOT FOUND THEN RETURN FALSE; END IF;
  FOR v_step IN 1..100 LOOP
    IF EXISTS (
      SELECT 1 FROM public.audit_events AS note
       WHERE note.event_type = 'company.passkey.ended' AND note.target_type = 'passkey'
         AND note.target_id = v_passkey.credential_id AND note.actor_id = v_passkey.organization_id
    ) THEN RETURN FALSE; END IF;
    IF v_passkey.ended_at IS NULL THEN RETURN TRUE; END IF;
    SELECT * INTO v_next FROM public.company_passkeys AS later
     WHERE later.organization_id = v_passkey.organization_id AND later.subject_ref = v_passkey.subject_ref
       AND later.created_at > v_passkey.created_at
     ORDER BY later.created_at LIMIT 1;
    IF NOT FOUND THEN RETURN FALSE; END IF;
    -- Written down for this person just before the passkey was stored. A later
    -- note belongs to a try that failed.
    SELECT note.after_state INTO v_note FROM public.audit_events AS note
     WHERE note.event_type = 'company.passkey.vouched' AND note.target_type = 'passkey'
       AND note.target_id = v_next.credential_id AND note.actor_id = v_next.organization_id
       AND note.after_state->>'subject_ref' = v_next.subject_ref AND note.created_at <= v_next.created_at
     ORDER BY note.created_at DESC LIMIT 1;
    IF NOT FOUND OR v_note->>'by' IS DISTINCT FROM 'own_passkey'
       OR v_note->>'credential_id' IS DISTINCT FROM v_passkey.credential_id THEN
      RETURN FALSE;
    END IF;
    v_passkey := v_next;
  END LOOP;
  RETURN FALSE;
END;
$function$;

-- A job is never taken on an approval whose passkey no longer stands. Both
-- functions that take a job store when the person approved, so this holds for
-- every way in, whether a person had to be asked or not.
CREATE OR REPLACE FUNCTION public.exchange_job_approval_stands()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_credential_id TEXT;
BEGIN
  IF NEW.approved_at IS NULL THEN RETURN NEW; END IF;
  SELECT credential_id INTO v_credential_id FROM public.exchange_approvals
   WHERE instruction_hash = NEW.instruction_hash AND decision = 'yes';
  IF NOT FOUND OR NOT public.company_passkey_stands(v_credential_id) THEN
    RAISE EXCEPTION 'approval_ended' USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;
END;
$function$;

DROP TRIGGER IF EXISTS exchange_job_approval_stands ON public.exchange_jobs;
CREATE TRIGGER exchange_job_approval_stands
BEFORE INSERT ON public.exchange_jobs
FOR EACH ROW EXECUTE FUNCTION public.exchange_job_approval_stands();

-- The company ends a passkey. Ending it again changes nothing. One that was
-- replaced already is left as it is.
CREATE OR REPLACE FUNCTION public.end_company_passkey(p_organization_id TEXT, p_credential_id TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_passkey public.company_passkeys%ROWTYPE;
BEGIN
  SELECT * INTO v_passkey FROM public.company_passkeys
   WHERE credential_id = p_credential_id AND organization_id = p_organization_id
     FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'passkey_not_found' USING ERRCODE = 'P0001'; END IF;
  IF v_passkey.ended_at IS NOT NULL THEN RETURN; END IF;
  UPDATE public.company_passkeys SET ended_at = pg_catalog.clock_timestamp() WHERE credential_id = p_credential_id;
  IF NOT EXISTS (
    SELECT 1 FROM public.audit_events AS note
     WHERE note.event_type = 'company.passkey.ended' AND note.target_type = 'passkey'
       AND note.target_id = p_credential_id AND note.actor_id = p_organization_id
  ) THEN
    PERFORM public.company_audit('company.passkey.ended', p_organization_id, 'passkey', p_credential_id,
      pg_catalog.jsonb_build_object('subject_ref', v_passkey.subject_ref));
  END IF;
END;
$function$;

-- Stores a new passkey like register_company_passkey, but only with the note that
-- says what stood behind it, for this link and this passkey:
--
--   nobody in the company ever had one    'company_key', on the first day of the account
--   this person has one, or had one       'own_passkey', naming one of theirs that works
--   this person never had one             'colleague', naming one that works, of somebody
--                                         who is still that person and may approve something
--   in every case                         'domain': the service saw the record in DNS
--
-- A passkey that was ended counts as one they had. Links of one company are used
-- one after the other, so two of them cannot both be its first.
CREATE OR REPLACE FUNCTION public.register_company_passkey_confirmed(p_token_hash TEXT, p_credential_id TEXT, p_public_key TEXT, p_counter BIGINT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
  v_invite public.company_passkey_invites%ROWTYPE;
  v_note JSONB;
  v_by TEXT;
  v_confirming public.company_passkeys%ROWTYPE;
BEGIN
  UPDATE public.company_passkey_invites AS invite SET used_at = pg_catalog.clock_timestamp()
    FROM public.company_people AS person
   WHERE invite.token_hash = p_token_hash AND invite.used_at IS NULL AND invite.expires_at > pg_catalog.now()
     AND person.organization_id = invite.organization_id AND person.subject_ref = invite.subject_ref
     AND person.directory_user_id = invite.directory_user_id
  RETURNING invite.* INTO v_invite;
  IF NOT FOUND THEN RAISE EXCEPTION 'invite_not_usable' USING ERRCODE = 'P0001'; END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('company_passkeys:' || v_invite.organization_id, 0));

  SELECT note.after_state INTO v_note FROM public.audit_events AS note
   WHERE note.event_type = 'company.passkey.vouched' AND note.target_type = 'passkey'
     AND note.target_id = p_credential_id AND note.actor_id = v_invite.organization_id
     AND note.after_state->>'token_hash' = p_token_hash
   ORDER BY note.created_at DESC LIMIT 1;
  v_by := v_note->>'by';
  IF v_by IS NULL THEN
    RAISE EXCEPTION 'passkey_needs_confirmation' USING ERRCODE = 'P0001';
  ELSIF v_by = 'domain' THEN
    NULL;
  ELSIF NOT EXISTS (SELECT 1 FROM public.company_passkeys WHERE organization_id = v_invite.organization_id) THEN
    IF v_by <> 'company_key' OR NOT EXISTS (
      SELECT 1 FROM public.company_accounts AS account
       WHERE account.organization_id = v_invite.organization_id
         AND account.verified_at > pg_catalog.clock_timestamp() - INTERVAL '24 hours'
    ) THEN
      RAISE EXCEPTION 'passkey_needs_confirmation' USING ERRCODE = 'P0001';
    END IF;
  ELSE
    SELECT * INTO v_confirming FROM public.company_passkeys AS confirming
     WHERE confirming.credential_id = v_note->>'credential_id' AND confirming.organization_id = v_invite.organization_id
       AND confirming.ended_at IS NULL
       AND NOT EXISTS (
         SELECT 1 FROM public.audit_events AS ended
          WHERE ended.event_type = 'company.passkey.ended' AND ended.target_type = 'passkey'
            AND ended.target_id = confirming.credential_id AND ended.actor_id = confirming.organization_id
       );
    IF NOT FOUND THEN RAISE EXCEPTION 'passkey_needs_confirmation' USING ERRCODE = 'P0001'; END IF;
    IF EXISTS (
      SELECT 1 FROM public.company_passkeys AS own
       WHERE own.organization_id = v_invite.organization_id AND own.directory_user_id = v_invite.directory_user_id
    ) THEN
      IF v_by <> 'own_passkey' OR v_confirming.directory_user_id IS DISTINCT FROM v_invite.directory_user_id THEN
        RAISE EXCEPTION 'passkey_needs_confirmation' USING ERRCODE = 'P0001';
      END IF;
    ELSIF v_by <> 'colleague'
       OR NOT EXISTS (
         SELECT 1 FROM public.company_people AS person
          WHERE person.organization_id = v_confirming.organization_id AND person.subject_ref = v_confirming.subject_ref
            AND person.directory_user_id = v_confirming.directory_user_id
       )
       OR NOT EXISTS (
         SELECT 1 FROM public.authorities AS held
          WHERE held.organization_id = v_confirming.organization_id AND held.subject_type = 'human_approver'
            AND held.subject_ref = v_confirming.subject_ref AND held.status = 'active'
            AND held.valid_to > pg_catalog.clock_timestamp()
       ) THEN
      RAISE EXCEPTION 'passkey_needs_confirmation' USING ERRCODE = 'P0001';
    END IF;
  END IF;

  UPDATE public.company_passkeys SET ended_at = pg_catalog.clock_timestamp()
   WHERE organization_id = v_invite.organization_id AND subject_ref = v_invite.subject_ref AND ended_at IS NULL;
  INSERT INTO public.company_passkeys (credential_id, organization_id, subject_ref, directory_user_id, public_key, counter)
  VALUES (p_credential_id, v_invite.organization_id, v_invite.subject_ref, v_invite.directory_user_id, p_public_key, p_counter);
  PERFORM public.company_audit('company.passkey.registered', v_invite.organization_id, 'person', v_invite.subject_ref,
    pg_catalog.jsonb_build_object('credential_id', p_credential_id, 'vouched_by', v_by));
END;
$function$;

REVOKE ALL ON FUNCTION public.company_passkey_stands(TEXT) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.exchange_job_approval_stands() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.end_company_passkey(TEXT, TEXT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.end_company_passkey(TEXT, TEXT) TO service_role;
REVOKE ALL ON FUNCTION public.register_company_passkey_confirmed(TEXT, TEXT, TEXT, BIGINT) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.register_company_passkey_confirmed(TEXT, TEXT, TEXT, BIGINT) TO service_role;

-- ---------------------------------------------------------------------------
-- The policy engine: passkeys of an organization's approvers
-- ---------------------------------------------------------------------------

-- A new passkey of an approver is never refused for want of a confirmation, so a
-- lost phone locks nobody out. One that nobody confirmed counts from 72 hours
-- later, and this function decides that itself: it reads no start that is sent to
-- it. It counts at once only
--
--   as the very first passkey of the organization;
--   for an approver who has one or had one: with a note that one of their own
--     confirmed it, one that works, or one from before the directory while none
--     of theirs works;
--   for an approver who never had one: with a note that another approver's
--     passkey confirmed it, one that works, of somebody who holds an authority;
--     or one from before the directory, while no passkey of the organization works.
--
-- A passkey from before the directory confirms only if it counted when the
-- organization's first provisioning token ended it, and its owner still holds a
-- grant of Class A that they held then. So nobody confirms whom the organization
-- has shut off or taken the grant from since. Enrollments of one organization
-- happen one after the other, so two of them cannot both pass as its first.
--
-- Everything else in this function is what it was. Name, arguments and grants
-- stay, and `valid_from` is new in the answer.
CREATE OR REPLACE FUNCTION public.complete_webauthn_registration_atomic(
  p_challenge_id UUID,
  p_organization_id TEXT,
  p_approver_id TEXT,
  p_credential JSONB
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
SET lock_timeout = '2s'
SET statement_timeout = '5s'
AS $function$
DECLARE
  v_challenge RECORD;
  v_directory_user RECORD;
  v_transports TEXT[];
  v_credential_id TEXT;
  v_enrollment_basis TEXT;
  v_directory_user_id UUID;
  v_completed_at TIMESTAMPTZ;
  v_note JSONB;
  v_by public.approver_credentials%ROWTYPE;
  v_before BOOLEAN;
  v_valid_from TIMESTAMPTZ;
BEGIN
  SELECT id, kind, organization_id, approver_id, consumed_at, expires_at
    INTO v_challenge
    FROM public.webauthn_challenges
   WHERE id = p_challenge_id
   FOR UPDATE;

  IF NOT FOUND
     OR v_challenge.kind <> 'registration'
     OR v_challenge.organization_id IS DISTINCT FROM p_organization_id
     OR v_challenge.approver_id IS DISTINCT FROM p_approver_id THEN
    RETURN pg_catalog.jsonb_build_object('error', 'challenge_not_found');
  END IF;
  IF v_challenge.consumed_at IS NOT NULL THEN
    RETURN pg_catalog.jsonb_build_object('error', 'challenge_consumed');
  END IF;
  v_credential_id := NULLIF(p_credential->>'credential_id', '');
  IF v_credential_id IS NULL THEN
    RETURN pg_catalog.jsonb_build_object('error', 'credential_missing');
  END IF;

  v_enrollment_basis := COALESCE(
    NULLIF(p_credential->>'enrollment_basis', ''),
    'operator_attested'
  );
  IF v_enrollment_basis NOT IN ('directory', 'operator_attested') THEN
    RETURN pg_catalog.jsonb_build_object('error', 'enrollment_basis_invalid');
  END IF;

  BEGIN
    v_directory_user_id := NULLIF(p_credential->>'directory_user_id', '')::UUID;
  EXCEPTION
    WHEN invalid_text_representation THEN
      RETURN pg_catalog.jsonb_build_object('error', 'directory_user_invalid');
  END;
  IF (v_enrollment_basis = 'directory') IS DISTINCT FROM (v_directory_user_id IS NOT NULL) THEN
    RETURN pg_catalog.jsonb_build_object('error', 'directory_basis_mismatch');
  END IF;

  LOCK TABLE public.scim_provisioning_tokens IN SHARE MODE;
  IF v_enrollment_basis = 'operator_attested' AND EXISTS (
    SELECT 1
      FROM public.scim_provisioning_tokens AS token
     WHERE token.organization_id = p_organization_id
  ) THEN
    RETURN pg_catalog.jsonb_build_object('error', 'directory_required');
  END IF;

  IF v_enrollment_basis = 'directory' THEN
    SELECT directory_user.id, directory_user.user_name, directory_user.active
      INTO v_directory_user
      FROM public.scim_users AS directory_user
     WHERE directory_user.id = v_directory_user_id
       AND directory_user.user_name = p_approver_id
       AND directory_user.active = TRUE
       AND EXISTS (
         SELECT 1
           FROM public.scim_provisioning_tokens AS token
          WHERE token.tenant_id = directory_user.tenant_id
            AND token.organization_id = p_organization_id
       )
     FOR UPDATE;
    IF NOT FOUND THEN
      RETURN pg_catalog.jsonb_build_object('error', 'directory_user_inactive');
    END IF;
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended('approver_credentials:' || p_organization_id, 0)
  );

  v_completed_at := pg_catalog.clock_timestamp();
  IF v_challenge.expires_at <= v_completed_at THEN
    RETURN pg_catalog.jsonb_build_object('error', 'challenge_expired');
  END IF;

  IF EXISTS (SELECT 1 FROM public.approver_credentials WHERE organization_id = p_organization_id) THEN
    v_valid_from := v_completed_at + INTERVAL '72 hours';
    SELECT note.after_state INTO v_note
      FROM public.audit_events AS note
     WHERE note.target_type = 'approver_credential'
       AND note.target_id = v_credential_id
       AND note.event_type = 'approver.passkey.vouched'
       AND note.after_state->>'organization_id' = p_organization_id
       AND note.after_state->>'challenge_id' = p_challenge_id::TEXT
     ORDER BY note.created_at DESC
     LIMIT 1;
    -- The passkey that is said to have confirmed it: Class A and inside its dates.
    SELECT confirming.* INTO v_by
      FROM public.approver_credentials AS confirming
     WHERE confirming.organization_id = p_organization_id
       AND confirming.credential_id = v_note->>'confirming_credential_id'
       AND confirming.key_class = 'A'
       AND confirming.valid_from <= v_completed_at
       AND (confirming.valid_to IS NULL OR confirming.valid_to > v_completed_at);
    IF FOUND THEN
      v_before := COALESCE(v_by.revoked_at IS NOT NULL AND v_by.enrollment_basis = 'operator_attested'
        AND v_by.valid_from <= v_by.revoked_at
        AND v_by.revoked_at >= (
          SELECT pg_catalog.min(token.created_at) FROM public.scim_provisioning_tokens AS token
           WHERE token.organization_id = p_organization_id)
        AND EXISTS (
          SELECT 1 FROM public.authorities AS held
           WHERE held.organization_id = p_organization_id AND held.subject_type = 'human_approver'
             AND held.subject_ref = v_by.approver_id AND held.assurance_class = 'A'
             AND held.created_at <= v_by.revoked_at AND held.valid_from <= v_by.revoked_at
             AND held.status = 'active' AND held.revoked_at IS NULL
             AND (held.valid_to IS NULL OR held.valid_to > v_completed_at)), FALSE);
      IF EXISTS (
        SELECT 1 FROM public.approver_credentials AS theirs
         WHERE theirs.organization_id = p_organization_id AND theirs.approver_id = p_approver_id
      ) THEN
        IF v_note->>'by' = 'own_passkey' AND v_by.approver_id = p_approver_id AND (
          v_by.revoked_at IS NULL
          OR (v_before AND NOT EXISTS (
            SELECT 1 FROM public.approver_credentials AS own
             WHERE own.organization_id = p_organization_id AND own.approver_id = p_approver_id
               AND own.key_class = 'A' AND own.revoked_at IS NULL
               AND own.valid_from <= v_completed_at AND (own.valid_to IS NULL OR own.valid_to > v_completed_at)))
        ) THEN
          v_valid_from := NULL;
        END IF;
      ELSIF v_note->>'by' = 'colleague' AND v_by.revoked_at IS NULL AND EXISTS (
        SELECT 1 FROM public.authorities AS held
         WHERE held.organization_id = p_organization_id AND held.subject_type = 'human_approver'
           AND held.subject_ref = v_by.approver_id AND held.status = 'active' AND held.revoked_at IS NULL
           AND held.assurance_class = 'A'
           AND held.valid_from <= v_completed_at AND (held.valid_to IS NULL OR held.valid_to > v_completed_at)
      ) THEN
        v_valid_from := NULL;
      ELSIF v_note->>'by' = 'before_directory' AND v_before AND NOT EXISTS (
        SELECT 1 FROM public.approver_credentials AS working
         WHERE working.organization_id = p_organization_id
           AND working.key_class = 'A' AND working.revoked_at IS NULL
           AND working.valid_from <= v_completed_at AND (working.valid_to IS NULL OR working.valid_to > v_completed_at)
      ) THEN
        v_valid_from := NULL;
      END IF;
    END IF;
  END IF;

  IF pg_catalog.jsonb_typeof(p_credential->'transports') = 'array' THEN
    SELECT pg_catalog.array_agg(value)
      INTO v_transports
      FROM pg_catalog.jsonb_array_elements_text(p_credential->'transports');
  END IF;

  INSERT INTO public.approver_credentials (
    organization_id, approver_id, approver_name, credential_id,
    public_key_cose, public_key_spki, key_class, sign_count, transports,
    attestation_fmt, attested_by, enrollment_basis, directory_user_id, valid_from
  ) VALUES (
    p_organization_id, p_approver_id,
    NULLIF(p_credential->>'approver_name', ''), v_credential_id,
    p_credential->>'public_key_cose', p_credential->>'public_key_spki',
    COALESCE(NULLIF(p_credential->>'key_class', ''), 'A'),
    COALESCE((p_credential->>'sign_count')::BIGINT, 0), v_transports,
    NULLIF(p_credential->>'attestation_fmt', ''),
    NULLIF(p_credential->>'attested_by', ''),
    v_enrollment_basis, v_directory_user_id, COALESCE(v_valid_from, pg_catalog.now())
  );

  UPDATE public.webauthn_challenges
     SET consumed_at = v_completed_at
   WHERE id = p_challenge_id;

  RETURN pg_catalog.jsonb_build_object(
    'credential_id', v_credential_id,
    'consumed', true,
    'enrollment_basis', v_enrollment_basis,
    'directory_user_id', v_directory_user_id,
    'valid_from', COALESCE(v_valid_from, pg_catalog.now())
  );
EXCEPTION
  WHEN unique_violation THEN
    RETURN pg_catalog.jsonb_build_object('error', 'credential_exists');
END;
$function$;

REVOKE ALL ON FUNCTION public.complete_webauthn_registration_atomic(UUID, TEXT, TEXT, JSONB)
  FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.complete_webauthn_registration_atomic(UUID, TEXT, TEXT, JSONB)
  TO service_role;
