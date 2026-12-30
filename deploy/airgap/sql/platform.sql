-- SPDX-License-Identifier: Apache-2.0
-- What the EP migrations take for granted on hosted Supabase and a plain
-- PostgreSQL does not have. install.sh runs this file as the database
-- superuser before the migrations. It is safe to run again.

DO $roles$
BEGIN
  -- The roles PostgREST switches to, chosen by the role claim of the JWT.
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'service_role') THEN
    CREATE ROLE service_role NOLOGIN BYPASSRLS;
  END IF;
  -- PostgREST's own login. It holds no privilege of its own and can only
  -- switch to the three roles above. install.sh sets its password.
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'authenticator') THEN
    CREATE ROLE authenticator LOGIN NOINHERIT;
  END IF;
  -- Two hosted logins that migrations name: the role that runs them, and the
  -- schema check. Nothing logs in as either here. When POSTGRES_USER is
  -- postgres, the first already exists as the superuser.
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'postgres') THEN
    CREATE ROLE postgres NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'schema_gate') THEN
    CREATE ROLE schema_gate NOLOGIN;
  END IF;
END
$roles$;
GRANT anon, authenticated, service_role TO authenticator;

CREATE SCHEMA IF NOT EXISTS extensions;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;
GRANT USAGE ON SCHEMA public, extensions TO anon, authenticated, service_role;
-- Functions without a search path of their own find pgcrypto and vector through
-- this one. PostgREST adds the same two schemas (PGRST_DB_EXTRA_SEARCH_PATH).
DO $search_path$
BEGIN
  EXECUTE pg_catalog.format(
    'ALTER DATABASE %I SET search_path TO "$user", public, extensions',
    pg_catalog.current_database()
  );
END
$search_path$;

-- Hosted Supabase also gives anon and authenticated default privileges on new
-- objects, and the migrations take them away again. Here only the application's
-- role receives them.
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON FUNCTIONS TO service_role;

-- Named by row-level-security policies in the migrations.
CREATE SCHEMA IF NOT EXISTS auth;
GRANT USAGE ON SCHEMA auth TO anon, authenticated, service_role;
CREATE OR REPLACE FUNCTION auth.role()
RETURNS TEXT
LANGUAGE sql
STABLE
SET search_path = ''
AS $auth_role$
  SELECT NULLIF(pg_catalog.current_setting('request.jwt.claims', TRUE), '')::JSONB ->> 'role';
$auth_role$;
