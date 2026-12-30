-- SPDX-License-Identifier: Apache-2.0
-- Give every database three things that only the hosted one has.
--
-- The hosted database was changed outside the migrations, and the application
-- relies on the result. A database built from the migrations, such as an
-- air-gapped install, lacked:
--
--   1. The event types 'handshake' and 'signoff'. 032_protocol_events allows six
--      others, while the handshake and signoff functions that came later write
--      these two, so every handshake was refused with 23514.
--   2. created_at on the signoff tables, by which the signoff queue sorts.
--   3. The lock on resolve_authenticated_actor. The migration that locks such
--      functions came before the one that creates this function, so a request
--      without a token could still call it.
--
-- On the hosted database this changes nothing. The constraint takes no lock
-- there, because it is compared first.

DO $protocol_event_aggregate_types$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint AS existing
    WHERE existing.conrelid = 'public.protocol_events'::regclass
      AND existing.conname = 'protocol_events_aggregate_type_check'
      AND existing.convalidated
      AND pg_catalog.pg_get_constraintdef(existing.oid) =
        'CHECK ((aggregate_type = ANY (ARRAY[''receipt''::text, ''commit''::text, '
        || '''dispute''::text, ''report''::text, ''delegation''::text, '
        || '''entity''::text, ''handshake''::text, ''signoff''::text])))'
  ) THEN
    RETURN;
  END IF;

  ALTER TABLE public.protocol_events
    DROP CONSTRAINT IF EXISTS protocol_events_aggregate_type_check,
    ADD CONSTRAINT protocol_events_aggregate_type_check CHECK (
      aggregate_type IN (
        'receipt', 'commit', 'dispute', 'report', 'delegation', 'entity',
        'handshake', 'signoff'
      )
    );
END
$protocol_event_aggregate_types$;

ALTER TABLE public.signoff_challenges
  ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT now();
ALTER TABLE public.signoff_attestations
  ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT now();

REVOKE EXECUTE ON FUNCTION public.resolve_authenticated_actor(TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.resolve_authenticated_actor(TEXT) TO service_role;
