-- SPDX-License-Identifier: Apache-2.0
-- Let every protocol command leave its audit event.
--
-- lib/protocol-write.ts records the expiry of continuity claims as 'continuity'
-- and the Eye commands as 'eye'. The constraint allowed neither. The hourly job
-- expired the claims, and then the database refused the event.
ALTER TABLE public.protocol_events
  DROP CONSTRAINT IF EXISTS protocol_events_aggregate_type_check,
  ADD CONSTRAINT protocol_events_aggregate_type_check CHECK (
    aggregate_type IN (
      'receipt', 'commit', 'dispute', 'report', 'delegation', 'entity',
      'handshake', 'signoff', 'continuity', 'eye'
    )
  );
