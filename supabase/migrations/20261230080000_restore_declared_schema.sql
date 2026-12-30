-- SPDX-License-Identifier: Apache-2.0
-- Give the hosted database the columns and references the application uses.
--
-- It lacks parts of 030, 034, 047, 049, 050, 053 and 067, although all of them
-- are journaled as applied. So it refuses new receipts, entity registrations,
-- approval requests, the consumption of handshakes and approvals, changes to
-- continuity claims, trust reports, and webhook deliveries.
--
-- Each step adds what is missing and leaves alone what is there. A database built
-- from the migrations only loses one index of 034. No row is deleted or rewritten.

-- Receipts (034): one receipt per idempotency key.
ALTER TABLE public.receipts ADD COLUMN IF NOT EXISTS idempotency_key TEXT;
COMMENT ON COLUMN public.receipts.idempotency_key IS
  'Application-generated idempotency key. DB uniqueness is the primary replay protection.';
CREATE UNIQUE INDEX IF NOT EXISTS idx_receipts_idempotency_key
  ON public.receipts (idempotency_key)
  WHERE idempotency_key IS NOT NULL;
-- Only databases built from the migrations have this index. It leaves out the
-- entity, and so refuses a receipt about the second party of a transaction. The
-- application allows that receipt, and idx_receipts_dedup includes the entity.
DROP INDEX IF EXISTS public.idx_receipts_submitter_tx_type;

-- Entities: 028 was to drop api_key_hash, which registration no longer writes.
-- Where the column is still mandatory, it refuses every registration.
DO $legacy_api_key_hash$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_attribute
    WHERE attrelid = 'public.entities'::regclass
      AND attname = 'api_key_hash' AND NOT attisdropped AND attnotnull
  ) THEN
    ALTER TABLE public.entities ALTER COLUMN api_key_hash DROP NOT NULL;
  END IF;
END
$legacy_api_key_hash$;

-- Handshakes (047): the action a handshake was consumed for.
ALTER TABLE public.handshake_consumptions ADD COLUMN IF NOT EXISTS consumed_by_action TEXT;

-- Signoffs (049, 050): handshake_id holds the id of the handshake's binding. The
-- hosted references name handshakes instead and refuse every approval request.
-- Rows from before the functions wrote binding ids keep their handshake ids, so
-- the new references check new rows only.
DO $signoff_binding$
DECLARE
  v_table TEXT;
BEGIN
  FOREACH v_table IN ARRAY ARRAY[
    'signoff_challenges', 'signoff_attestations', 'signoff_events'
  ] LOOP
    IF EXISTS (
      SELECT 1 FROM pg_catalog.pg_constraint
      WHERE conrelid = pg_catalog.format('public.%I', v_table)::regclass
        AND conname = v_table || '_handshake_id_fkey'
        AND confrelid = 'public.handshakes'::regclass
    ) THEN
      EXECUTE pg_catalog.format(
        'ALTER TABLE public.%1$I DROP CONSTRAINT %2$I, ADD CONSTRAINT %2$I '
        'FOREIGN KEY (handshake_id) REFERENCES public.handshake_bindings (id) NOT VALID',
        v_table, v_table || '_handshake_id_fkey'
      );
    END IF;
  END LOOP;
END
$signoff_binding$;

-- Continuity claims (067): withdrawal, and the dispute that froze a claim.
ALTER TABLE public.continuity_claims
  ADD COLUMN IF NOT EXISTS withdrawn_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS withdrawn_by TEXT,
  ADD COLUMN IF NOT EXISTS withdrawn_reason TEXT,
  ADD COLUMN IF NOT EXISTS frozen_dispute_id TEXT;
DO $continuity_status$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conrelid = 'public.continuity_claims'::regclass
      AND conname = 'continuity_claims_status_check'
      AND pg_catalog.pg_get_constraintdef(oid) LIKE '%''withdrawn''%'
  ) THEN
    ALTER TABLE public.continuity_claims
      DROP CONSTRAINT IF EXISTS continuity_claims_status_check,
      ADD CONSTRAINT continuity_claims_status_check CHECK (status IN (
        'pending', 'under_challenge', 'approved_full', 'approved_partial',
        'rejected', 'frozen_pending_dispute', 'expired', 'withdrawn'
      ));
  END IF;
END
$continuity_status$;

-- Trust reports (030): the abuse check counts them by hashed address.
ALTER TABLE public.trust_reports ADD COLUMN IF NOT EXISTS reporter_ip_hash TEXT;
COMMENT ON COLUMN public.trust_reports.reporter_ip_hash IS
  'Truncated SHA-256 hash of reporter IP address. Used for abuse throttling, never stores raw IP.';
CREATE INDEX IF NOT EXISTS idx_trust_reports_entity_type_created
  ON public.trust_reports (entity_id, report_type, created_at);
CREATE INDEX IF NOT EXISTS idx_trust_reports_ip_hash_created
  ON public.trust_reports (reporter_ip_hash, created_at)
  WHERE reporter_ip_hash IS NOT NULL;

-- Webhooks (053): the hosted tables have the same columns under other names.
-- Renaming keeps values, defaults and indexes.
DO $webhook_names$
DECLARE
  v_rename RECORD;
BEGIN
  FOR v_rename IN
    SELECT * FROM (VALUES
      ('webhook_deliveries', 'attempt_count', 'attempts'),
      ('webhook_deliveries', 'http_status', 'response_status'),
      ('webhook_endpoints', 'consecutive_failures', 'failure_count')
    ) AS names (table_name, hosted_name, declared_name)
  LOOP
    IF EXISTS (
      SELECT 1 FROM pg_catalog.pg_attribute
      WHERE attrelid = pg_catalog.format('public.%I', v_rename.table_name)::regclass
        AND attname = v_rename.hosted_name AND NOT attisdropped
    ) THEN
      EXECUTE pg_catalog.format(
        'ALTER TABLE public.%I RENAME COLUMN %I TO %I',
        v_rename.table_name, v_rename.hosted_name, v_rename.declared_name
      );
    END IF;
  END LOOP;
END
$webhook_names$;
ALTER TABLE public.webhook_endpoints ADD COLUMN IF NOT EXISTS last_success_at TIMESTAMPTZ;
