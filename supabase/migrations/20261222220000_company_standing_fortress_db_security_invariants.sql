-- SPDX-License-Identifier: Apache-2.0
-- States again, in one place the schema audit reads, that the company tables are
-- closed to clients and read-only for the application role.

ALTER TABLE public.company_accounts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.company_accounts FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.company_accounts FROM service_role;
GRANT SELECT ON TABLE public.company_accounts TO service_role;

ALTER TABLE public.company_directories ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.company_directories FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.company_directories FROM service_role;
GRANT SELECT ON TABLE public.company_directories TO service_role;

ALTER TABLE public.company_people ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.company_people FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.company_people FROM service_role;
GRANT SELECT ON TABLE public.company_people TO service_role;

ALTER TABLE public.company_links ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.company_links FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.company_links FROM service_role;
GRANT SELECT ON TABLE public.company_links TO service_role;

REVOKE SELECT (signing_key), INSERT (signing_key), UPDATE (signing_key)
  ON TABLE public.company_directories FROM PUBLIC, anon, authenticated;
REVOKE SELECT (token_hash, handle_hash), INSERT (token_hash, handle_hash), UPDATE (token_hash, handle_hash)
  ON TABLE public.company_links FROM PUBLIC, anon, authenticated;
