-- SPDX-License-Identifier: Apache-2.0
-- An entity_id in the form of a UUID is read as the row ID of an entity by the
-- lookups that take either. No new one can be stored.
--
-- This is a trigger on writes of entity_id, and not a CHECK constraint, so that
-- a row from before can still be changed, for example to suspend it.

CREATE OR REPLACE FUNCTION public.refuse_row_id_as_entity_id()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ''
AS $function$
BEGIN
  IF NEW.entity_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    RAISE EXCEPTION 'entity_id_has_row_id_form' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;

REVOKE ALL ON FUNCTION public.refuse_row_id_as_entity_id() FROM PUBLIC, anon, authenticated, service_role;

DROP TRIGGER IF EXISTS entity_id_is_not_a_row_id ON public.entities;
CREATE TRIGGER entity_id_is_not_a_row_id
  BEFORE INSERT OR UPDATE OF entity_id ON public.entities
  FOR EACH ROW EXECUTE FUNCTION public.refuse_row_id_as_entity_id();
