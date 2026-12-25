-- SPDX-License-Identifier: Apache-2.0
-- States again, in one place the schema audit reads, that the clearinghouse
-- tables are closed to clients and read-only for the application role.

ALTER TABLE public.clearing_members ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.clearing_members FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.clearing_members FROM service_role;
GRANT SELECT ON TABLE public.clearing_members TO service_role;

ALTER TABLE public.clearing_member_keys ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.clearing_member_keys FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.clearing_member_keys FROM service_role;
GRANT SELECT ON TABLE public.clearing_member_keys TO service_role;

ALTER TABLE public.clearing_take_backs ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.clearing_take_backs FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.clearing_take_backs FROM service_role;
GRANT SELECT ON TABLE public.clearing_take_backs TO service_role;

ALTER TABLE public.clearing_entries ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.clearing_entries FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.clearing_entries FROM service_role;
GRANT SELECT ON TABLE public.clearing_entries TO service_role;

ALTER TABLE public.clearing_days ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.clearing_days FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.clearing_days FROM service_role;
GRANT SELECT ON TABLE public.clearing_days TO service_role;

ALTER TABLE public.clearing_outsider_days ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.clearing_outsider_days FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.clearing_outsider_days FROM service_role;
GRANT SELECT ON TABLE public.clearing_outsider_days TO service_role;

ALTER TABLE public.clearing_reports ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.clearing_reports FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.clearing_reports FROM service_role;
GRANT SELECT ON TABLE public.clearing_reports TO service_role;

ALTER TABLE public.clearing_subscriptions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.clearing_subscriptions FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.clearing_subscriptions FROM service_role;
GRANT SELECT ON TABLE public.clearing_subscriptions TO service_role;
