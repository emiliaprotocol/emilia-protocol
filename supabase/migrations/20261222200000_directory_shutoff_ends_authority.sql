-- SPDX-License-Identifier: Apache-2.0
-- When a company's directory shuts off, deletes, renames or moves a person, end
-- the authority recorded for that person in the same transaction.
--
-- The resolver already refuses a grant whose parent is revoked, so ending the
-- person's grant also ends the authority of any agent acting for them.
--
-- Turning the account back on never restores authority. It has to be granted
-- again, exactly as a revoked credential has to be enrolled again.
--
-- A company can have more than one directory. Any of them turning a person off
-- ends their authority, as it already ends their credentials. A row that was
-- off to begin with ends nothing while the person is active in another one.

CREATE OR REPLACE FUNCTION public.end_authority_on_directory_change()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_person public.scim_users%ROWTYPE;
  v_name TEXT;
  v_was_active BOOLEAN := FALSE;
  v_reason TEXT;
  v_organization_id TEXT;
  v_ended_at TIMESTAMPTZ;
  v_ended_count INTEGER;
BEGIN
  IF TG_OP = 'INSERT' THEN
    v_person := NEW;
    v_reason := 'directory_user_added_shut_off';
  ELSE
    v_person := OLD;
    v_was_active := OLD.active IS TRUE;
    v_reason := 'directory_user_deleted';
  END IF;
  v_name := pg_catalog.lower(pg_catalog.btrim(v_person.user_name));

  IF TG_OP = 'UPDATE' THEN
    v_reason := CASE
      WHEN NEW.active IS NOT TRUE THEN 'directory_user_shut_off'
      WHEN pg_catalog.lower(pg_catalog.btrim(NEW.user_name)) IS DISTINCT FROM v_name THEN 'directory_user_renamed'
      WHEN NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN 'directory_tenant_changed'
    END;
  END IF;
  IF v_reason IS NULL OR (TG_OP = 'INSERT' AND NEW.active IS TRUE) THEN
    RETURN NULL; -- Still the same active person.
  END IF;

  SELECT entity.organization_id INTO v_organization_id
    FROM public.entities AS entity
   WHERE entity.entity_id = v_person.tenant_id;
  IF NULLIF(v_organization_id, '') IS NULL THEN
    RETURN NULL; -- No organization, so no authority can be recorded for it.
  END IF;

  IF NOT v_was_active AND EXISTS (
    SELECT 1
      FROM public.scim_users AS other
      JOIN public.entities AS other_entity ON other_entity.entity_id = other.tenant_id
     WHERE other.active IS TRUE
       AND other.id <> v_person.id
       AND other_entity.organization_id = v_organization_id
       AND pg_catalog.lower(pg_catalog.btrim(other.user_name)) = v_name
  ) THEN
    RETURN NULL;
  END IF;

  -- A grant locks the person's credential before it writes the authority. Take
  -- the same lock first. A grant in progress then finishes before the update
  -- below, which sees it, and the two can never wait for each other.
  PERFORM 1
    FROM public.approver_credentials AS credential
   WHERE credential.organization_id = v_organization_id
     AND pg_catalog.lower(pg_catalog.btrim(credential.approver_id)) = v_name
   ORDER BY credential.credential_id
     FOR UPDATE;

  v_ended_at := pg_catalog.clock_timestamp();
  UPDATE public.authorities AS authority
     SET status = 'revoked',
         revoked_at = COALESCE(authority.revoked_at, v_ended_at)
   WHERE authority.organization_id = v_organization_id
     AND authority.subject_type = 'human_approver'
     AND pg_catalog.lower(pg_catalog.btrim(authority.subject_ref)) = v_name
     AND authority.status = 'active';
  GET DIAGNOSTICS v_ended_count = ROW_COUNT;

  IF v_ended_count > 0 THEN
    INSERT INTO public.audit_events (
      event_type, actor_id, actor_type, target_type, target_id, action,
      before_state, after_state
    ) VALUES (
      'scim.authority.ended', v_person.tenant_id, 'system', 'approver',
      v_person.user_name, 'end_authority', NULL,
      pg_catalog.jsonb_build_object(
        'organization_id', v_organization_id,
        'reason', v_reason,
        'authorities_ended', v_ended_count,
        'ended_at', v_ended_at
      )
    );
  END IF;
  RETURN NULL;
END;
$function$;

REVOKE ALL ON FUNCTION public.end_authority_on_directory_change()
  FROM PUBLIC, anon, authenticated, service_role;

DROP TRIGGER IF EXISTS directory_change_ends_authority ON public.scim_users;
CREATE TRIGGER directory_change_ends_authority
AFTER INSERT OR UPDATE OF active, user_name, tenant_id OR DELETE
ON public.scim_users
FOR EACH ROW EXECUTE FUNCTION public.end_authority_on_directory_change();

-- One-time cleanup: people who were shut off, deleted, renamed or moved before
-- this trigger existed. Deleted and renamed people have no directory row under
-- the old name, so they come from the audit trail, and only grants older than
-- that event count. Anyone active in a directory of the company is left alone.
WITH gone AS (
  SELECT entity.organization_id,
         pg_catalog.lower(pg_catalog.btrim(person.user_name)) AS name,
         'infinity'::TIMESTAMPTZ AS gone_at
    FROM public.scim_users AS person
    JOIN public.entities AS entity ON entity.entity_id = person.tenant_id
   WHERE person.active IS NOT TRUE
  UNION ALL
  SELECT entity.organization_id,
         pg_catalog.lower(pg_catalog.btrim(event.target_id)),
         event.created_at
    FROM public.audit_events AS event
    JOIN public.entities AS entity ON entity.entity_id = event.actor_id
   WHERE event.event_type = 'scim.approver.deprovisioned'
), ended AS (
  UPDATE public.authorities AS authority
     SET status = 'revoked',
         revoked_at = COALESCE(authority.revoked_at, pg_catalog.clock_timestamp())
   WHERE authority.subject_type = 'human_approver'
     AND authority.status = 'active'
     AND EXISTS (
       SELECT 1 FROM gone
        WHERE gone.organization_id = authority.organization_id
          AND gone.name = pg_catalog.lower(pg_catalog.btrim(authority.subject_ref))
          AND authority.created_at <= gone.gone_at
     )
     AND NOT EXISTS (
       SELECT 1
         FROM public.scim_users AS person
         JOIN public.entities AS entity ON entity.entity_id = person.tenant_id
        WHERE person.active IS TRUE
          AND entity.organization_id = authority.organization_id
          AND pg_catalog.lower(pg_catalog.btrim(person.user_name))
              = pg_catalog.lower(pg_catalog.btrim(authority.subject_ref))
     )
  RETURNING authority.organization_id, authority.subject_ref
)
INSERT INTO public.audit_events (
  event_type, actor_id, actor_type, target_type, target_id, action,
  before_state, after_state
)
SELECT 'scim.authority.ended', ended.organization_id, 'system', 'approver',
       ended.subject_ref, 'end_authority', NULL,
       pg_catalog.jsonb_build_object(
         'organization_id', ended.organization_id,
         'reason', 'cleanup_of_earlier_changes',
         'authorities_ended', pg_catalog.count(*)
       )
  FROM ended
 GROUP BY ended.organization_id, ended.subject_ref;
