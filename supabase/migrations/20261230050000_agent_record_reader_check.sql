-- SPDX-License-Identifier: Apache-2.0
-- One read-only readiness check for the three Agent Record readers.
--
-- GET /api/health must prove that service_role can run
-- read_agent_adoption_session, read_agent_record_refusal_source, and
-- read_agent_record_public. It called each of them with identifiers that do
-- not exist and expected P0002 (no_data_found). PostgREST answers P0002 with
-- HTTP 500, so every healthy check was recorded as three server errors, and an
-- error-rate alarm on the Data API could not tell a healthy check from an
-- outage.
--
-- check_agent_record_readers makes the same three calls inside the database
-- and returns TRUE when each of them raises P0002:
--
--   - It is SECURITY INVOKER, so the readers run with the privileges of the
--     role that calls it. A lost EXECUTE grant still fails the check.
--   - It names every argument, as PostgREST does, so a reader that was dropped
--     or whose parameters were renamed or retyped fails the check.
--   - It is STABLE, so PostgREST runs it in a READ ONLY transaction.
--   - It catches P0002 only. Every other error reaches the caller with its own
--     SQLSTATE, so a real fault is still an error and still visible as one.
--
-- The readers themselves are unchanged. Their P0002 is what the application
-- maps to 404, and no non-superuser can act as agent_record_store_owner to
-- replace read_agent_record_public (see 20260926120000).

CREATE FUNCTION public.check_agent_record_readers()
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = ''
SET statement_timeout = '2s'
AS $check_agent_record_readers$
BEGIN
  BEGIN
    PERFORM public.read_agent_adoption_session(
      p_adoption_id => '00000000-0000-4000-8000-000000000000'::UUID,
      p_session_token => 'eaa1_' || pg_catalog.repeat('0', 64)
    );
    RETURN FALSE;
  EXCEPTION WHEN no_data_found THEN
    NULL;
  END;

  BEGIN
    PERFORM public.read_agent_record_refusal_source(
      p_source_token => 'ep_arena_' || pg_catalog.repeat('0', 64),
      p_source_session_id => 'arena_session_' || pg_catalog.repeat('0', 32),
      p_source_attempt_id => 'arena_attempt_' || pg_catalog.repeat('0', 32)
    );
    RETURN FALSE;
  EXCEPTION WHEN no_data_found THEN
    NULL;
  END;

  -- A well-formed identifier, so that the call gets past the reader's shape
  -- check and reads the private tables.
  BEGIN
    PERFORM public.read_agent_record_public(
      p_record_id => 'agent_record_' || pg_catalog.repeat('0', 40)
    );
    RETURN FALSE;
  EXCEPTION WHEN no_data_found THEN
    NULL;
  END;

  RETURN TRUE;
END
$check_agent_record_readers$;

REVOKE ALL ON FUNCTION public.check_agent_record_readers()
  FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.check_agent_record_readers()
  TO service_role;
COMMENT ON FUNCTION public.check_agent_record_readers() IS
  'Readiness probe that runs the three Agent Record readers as the calling role with identifiers that do not exist; returns TRUE when each raises P0002, returns no record data, and lets every other error through.';

-- Refuse to commit unless the check is closed to the API roles and passes as
-- service_role on this database. The application starts to rely on it as soon
-- as it exists.
DO $assert_agent_record_readers$
DECLARE
  v_check OID := pg_catalog.to_regprocedure('public.check_agent_record_readers()');
  v_migration_role TEXT := CURRENT_USER;
  v_ready BOOLEAN;
BEGIN
  IF pg_catalog.has_function_privilege('anon', v_check, 'EXECUTE')
    OR pg_catalog.has_function_privilege('authenticated', v_check, 'EXECUTE')
    OR NOT pg_catalog.has_function_privilege('service_role', v_check, 'EXECUTE')
  THEN
    RAISE EXCEPTION 'check_agent_record_readers must be executable by service_role only'
      USING ERRCODE = '42501';
  END IF;

  EXECUTE 'SET ROLE service_role';
  v_ready := public.check_agent_record_readers();
  -- RESET ROLE could return the Supabase CLI to its restricted wire login.
  EXECUTE pg_catalog.format('SET ROLE %I', v_migration_role);
  IF v_ready IS NOT TRUE THEN
    RAISE EXCEPTION 'check_agent_record_readers does not pass on this database'
      USING ERRCODE = '55000';
  END IF;
END
$assert_agent_record_readers$;
