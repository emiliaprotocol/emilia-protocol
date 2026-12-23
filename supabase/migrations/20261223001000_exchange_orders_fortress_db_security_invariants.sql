-- SPDX-License-Identifier: Apache-2.0
-- States again, in one place the schema audit reads, that the orders table is
-- closed to clients and read-only for the application role.

ALTER TABLE public.exchange_orders ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.exchange_orders FROM PUBLIC, anon, authenticated, service_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.exchange_orders FROM service_role;
GRANT SELECT ON TABLE public.exchange_orders TO service_role;
