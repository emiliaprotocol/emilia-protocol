-- SPDX-License-Identifier: Apache-2.0
-- States again, in one place the schema audit reads, that the exchange tables
-- are closed to clients and read-only for the application role.

ALTER TABLE public.exchange_terms ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.exchange_terms FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.exchange_terms FROM service_role;
GRANT SELECT ON TABLE public.exchange_terms TO service_role;

ALTER TABLE public.exchange_agents ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.exchange_agents FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.exchange_agents FROM service_role;
GRANT SELECT ON TABLE public.exchange_agents TO service_role;

ALTER TABLE public.company_passkey_invites ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.company_passkey_invites FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.company_passkey_invites FROM service_role;
GRANT SELECT ON TABLE public.company_passkey_invites TO service_role;

ALTER TABLE public.company_passkeys ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.company_passkeys FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.company_passkeys FROM service_role;
GRANT SELECT ON TABLE public.company_passkeys TO service_role;

ALTER TABLE public.exchange_approvals ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.exchange_approvals FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.exchange_approvals FROM service_role;
GRANT SELECT ON TABLE public.exchange_approvals TO service_role;

ALTER TABLE public.exchange_jobs ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.exchange_jobs FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.exchange_jobs FROM service_role;
GRANT SELECT ON TABLE public.exchange_jobs TO service_role;

REVOKE SELECT (token_hash), INSERT (token_hash), UPDATE (token_hash)
  ON TABLE public.company_passkey_invites FROM PUBLIC, anon, authenticated;
