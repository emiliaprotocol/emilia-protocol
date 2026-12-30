-- SPDX-License-Identifier: Apache-2.0
-- The rate limiter of an install without egress. lib/rate-limit.ts calls
-- take_rate_limit when EP_RATE_LIMIT_BACKEND=postgres. install.sh runs this file
-- after the migrations. It is safe to run again and keeps the counters.
--
-- It counts as the Redis script in lib/rate-limit.ts does: at most p_max
-- requests in any p_window_seconds, and a refused request does not count.

CREATE SCHEMA IF NOT EXISTS rate_limit_private;
CREATE TABLE IF NOT EXISTS rate_limit_private.buckets (
  bucket TEXT PRIMARY KEY,
  hits TIMESTAMPTZ[] NOT NULL DEFAULT '{}',
  -- When the last hit leaves its window. The row is useless from then on.
  expires_at TIMESTAMPTZ NOT NULL DEFAULT 'infinity'
);
CREATE INDEX IF NOT EXISTS rate_limit_buckets_expiry_idx
  ON rate_limit_private.buckets (expires_at);

-- PostgREST exposes only the public schema, so the table has no REST endpoint.
REVOKE ALL ON SCHEMA rate_limit_private FROM PUBLIC;
REVOKE ALL ON TABLE rate_limit_private.buckets FROM PUBLIC;
GRANT USAGE ON SCHEMA rate_limit_private TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE rate_limit_private.buckets TO service_role;

CREATE OR REPLACE FUNCTION public.take_rate_limit(
  p_bucket TEXT,
  p_window_seconds INTEGER,
  p_max INTEGER
)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = ''
SET lock_timeout = '2s'
SET statement_timeout = '2s'
AS $take_rate_limit$
DECLARE
  v_window INTERVAL;
  v_hits TIMESTAMPTZ[];
  v_now TIMESTAMPTZ;
BEGIN
  IF p_bucket IS NULL OR p_bucket = ''
    OR p_window_seconds IS NULL OR p_window_seconds < 1
    OR p_max IS NULL OR p_max < 1
  THEN
    RAISE EXCEPTION 'rate limit input is invalid' USING ERRCODE = '22023';
  END IF;
  v_window := pg_catalog.make_interval(secs => p_window_seconds);

  LOOP
    INSERT INTO rate_limit_private.buckets (bucket) VALUES (p_bucket)
      ON CONFLICT (bucket) DO NOTHING;
    IF FOUND THEN
      -- Every new bucket removes up to ten useless ones, so the table stays as
      -- small as the number of buckets in use.
      DELETE FROM rate_limit_private.buckets AS stale
      WHERE stale.bucket IN (
        SELECT candidate.bucket
        FROM rate_limit_private.buckets AS candidate
        WHERE candidate.expires_at <= pg_catalog.clock_timestamp()
        ORDER BY candidate.expires_at
        LIMIT 10
        FOR UPDATE SKIP LOCKED
      );
    END IF;
    -- The row lock makes requests for one bucket take turns.
    SELECT counter.hits INTO v_hits
    FROM rate_limit_private.buckets AS counter
    WHERE counter.bucket = p_bucket
    FOR UPDATE;
    -- Not found only when another call removed the row in between.
    EXIT WHEN FOUND;
  END LOOP;

  v_now := pg_catalog.clock_timestamp();
  SELECT COALESCE(pg_catalog.array_agg(hit ORDER BY hit), '{}')
  INTO v_hits
  FROM pg_catalog.unnest(v_hits) AS hit
  WHERE hit > v_now - v_window;

  IF pg_catalog.cardinality(v_hits) >= p_max THEN
    RETURN pg_catalog.jsonb_build_object(
      'allowed', FALSE,
      'remaining', 0,
      'reset', GREATEST(
        1,
        pg_catalog.ceil(EXTRACT(EPOCH FROM v_hits[1] + v_window - v_now))::INTEGER
      )
    );
  END IF;

  UPDATE rate_limit_private.buckets AS counter
  SET hits = v_hits || v_now,
      expires_at = v_now + v_window
  WHERE counter.bucket = p_bucket;
  RETURN pg_catalog.jsonb_build_object(
    'allowed', TRUE,
    'remaining', p_max - pg_catalog.cardinality(v_hits) - 1,
    'reset', p_window_seconds
  );
END
$take_rate_limit$;

REVOKE ALL ON FUNCTION public.take_rate_limit(TEXT, INTEGER, INTEGER)
  FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.take_rate_limit(TEXT, INTEGER, INTEGER)
  TO service_role;
