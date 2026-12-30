#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# authority.sh — which agent may ask for which actions, who may approve them, and
# which key may enroll approvers. A new install has none of this and refuses every
# such request, and the app has no address for it: whoever runs the install decides.
#
# Run it on the isolated host, in the directory of the bundle. README.md, "Let a
# person approve", leads through it.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

# The action types of lib/guard-policies.ts, except policy_rollout, which only
# hosted tenant keys can ask for.
ACTIONS=(
  ai_agent_payment_action beneficiary_creation benefit_address_change
  benefit_bank_account_change caseworker_override gov.disbursement_release
  gov.eligibility_override gov.grant_disbursement gov.provider_enrollment_change
  gov.vendor_payment_destination_change large_payment_release vendor_bank_account_change
)

usage() {
  cat <<EOF
Usage:
  ./authority.sh agent AGENT --actions LIST --until DATE [--from DATE] [--limit AMOUNT] [--currency CODE]
      AGENT may ask for these actions.
  ./authority.sh approver AGENT PERSON --actions LIST --until DATE [--from DATE] [--limit AMOUNT] [--currency CODE]
      PERSON may approve these actions when AGENT asks.
  ./authority.sh admin-key AGENT NAME
      Prints an API key with which NAME can enroll the passkeys of AGENT's
      approvers, and do nothing else. NAME's earlier key stops working.
  ./authority.sh agent-key AGENT
      Ends AGENT's API keys and prints a new one.
  ./authority.sh end AGENT [PERSON]
      Ends what AGENT may ask for, or what PERSON may approve for AGENT and the
      passkeys PERSON enrolled for AGENT, at once. It names the other agents
      that still hold PERSON: run it for each of them as well.
  ./authority.sh list AGENT
      Shows all of the above for AGENT.

AGENT is the entity_id of a registered agent. PERSON is the name the person is
enrolled and asked under (3 to 128 letters, digits, or : _ . @ -).
Setting an entry again replaces it.
DATE is YYYY-MM-DD, in UTC. The entry is good from the start of the first day to the
end of the last. Without --from it starts now.
With a limit, every action of the entry has to state its amount and currency. Above
the limit AGENT is refused, and PERSON's approval does not count. CODE is USD unless
you name another.
LIST is one or more of these, with commas in between and no spaces:
$(printf '  %s\n' "${ACTIONS[@]}")
EOF
}

die() { echo "✗ $1" >&2; exit 1; }
wrong() { echo "✗ $1" >&2; echo "  ./authority.sh without arguments shows how to use it." >&2; exit 2; }

[ $# -gt 0 ] || { usage; exit; }
command="$1"; shift
case "$command" in
  agent | agent-key | list) names=(AGENT) ;;
  approver) names=(AGENT PERSON) ;;
  admin-key) names=(AGENT NAME) ;;
  end) names=(AGENT); if [ $# -gt 1 ]; then names+=(PERSON); fi ;;
  *) wrong "unknown command: $command" ;;
esac
for name in "${names[@]}"; do
  [[ "${1:-}" =~ ^[A-Za-z0-9:_.@-]{3,128}$ ]] || wrong "$command needs ${names[*]}"
  if [ "$name" = AGENT ]; then agent="$1"; else other="$1"; fi
  shift
done

actions="" from="" until="" limit="" currency=USD
while [ $# -gt 0 ]; do
  case "$command $1" in
    "agent --actions" | "approver --actions") actions="${2:-}" ;;
    "agent --from" | "approver --from") from="${2:-}" ;;
    "agent --until" | "approver --until") until="${2:-}" ;;
    "agent --limit" | "approver --limit") limit="${2:-}" ;;
    "agent --currency" | "approver --currency") currency="${2:-}" ;;
    *) wrong "unknown option for $command: $1" ;;
  esac
  [ -n "${2:-}" ] || wrong "$1 needs a value"
  shift 2
done

if [ "$command" = agent ] || [ "$command" = approver ]; then
  [ -n "$actions" ] || wrong "$command needs --actions"
  [[ "$actions" != *[[:space:]]* ]] || wrong "--actions takes names with commas in between, without spaces"
  IFS=, read -ra asked <<<"$actions"
  for action in "${asked[@]}"; do
    [[ " ${ACTIONS[*]} " == *" $action "* ]] || wrong "unknown action type: $action"
  done
  actions="$(IFS=,; echo "${asked[*]}")"
  for day in "$until" ${from:+"$from"}; do
    [[ "$day" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || wrong "$command needs --until, and dates as YYYY-MM-DD"
  done
  [[ ! "$until" < "$(date -u +%F)" ]] || die "--until $until is over"
  [[ ! "$until" < "$from" ]] || die "--until $until is before --from $from"
  [[ "$limit" =~ ^([0-9]+(\.[0-9]+)?)?$ ]] || wrong "--limit is a number such as 250000"
  [[ "$currency" =~ ^[A-Z]{3}$ ]] || wrong "--currency is a code such as USD"
fi

[ -f .env.airgap ] || die "no .env.airgap here: run this in the directory of the installed bundle"
# shellcheck disable=SC1091
set -a; . ./.env.airgap; set +a
# query <name=value>...: runs the SQL from standard input in one transaction, as the
# database superuser. psql puts the values where the SQL says :'name', and quotes them.
query() {
  local value values=()
  for value in "$@"; do values+=(-v "$value"); done
  docker compose --env-file .env.airgap -f docker-compose.airgap.yml exec -T \
    -e PGOPTIONS='-c client_min_messages=warning' db \
    psql -qX "${format[@]}" -v ON_ERROR_STOP=1 --single-transaction \
    -U "$POSTGRES_USER" -d "$POSTGRES_DB" "${values[@]}" -f -
}
format=(-At)

# People are asked, keys are issued and entries are looked up within one organization.
organization="$(query agent="$agent" <<'SQL'
SELECT organization_id FROM public.entities
WHERE entity_id = :'agent' AND status = 'active' AND metadata ->> 'airgap' IS DISTINCT FROM 'admin-key';
SQL
)"
[ -n "$organization" ] || die "no agent is registered as $agent (README.md, \"The first API key\")"
by="host:${SUDO_USER:-$(id -un)}"
new_key() { echo "ep_live_$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"; }
hash_of() { printf %s "$1" | sha256sum | cut -d' ' -f1; }

# The service looks at one entry of an agent and ignores the others, whichever is in
# force. So there is exactly one for each agent and person, and it is replaced.
set_entry() {
  query type="$1" subject="$2" role="$3" class="$4" organization="$organization" by="$by" \
    actions="$actions" from="$from" until="$until" limit="$limit" currency="$currency" <<'SQL'
WITH before AS (
  SELECT to_jsonb(entry) AS state FROM public.authorities AS entry
  WHERE key_id = concat_ws(':', 'airgap', :'type', :'organization', :'subject')
), entry AS (
  INSERT INTO public.authorities AS entry (
    key_id, public_key, algorithm, organization_id, subject_type, subject_ref, role,
    assurance_class, action_scopes, max_amount_usd, currency, status, valid_from, valid_to
  ) VALUES (
    concat_ws(':', 'airgap', :'type', :'organization', :'subject'), 'none', 'none',
    :'organization', :'type', :'subject', :'role', :'class', string_to_array(:'actions', ','),
    NULLIF(:'limit', '')::numeric, :'currency', 'active',
    COALESCE(NULLIF(:'from', '')::date::timestamp AT TIME ZONE 'UTC', now()),
    (:'until'::date + 1)::timestamp AT TIME ZONE 'UTC'
  )
  ON CONFLICT (key_id) DO UPDATE SET
    action_scopes = EXCLUDED.action_scopes, max_amount_usd = EXCLUDED.max_amount_usd,
    currency = EXCLUDED.currency, status = 'active', revoked_at = NULL,
    valid_from = EXCLUDED.valid_from, valid_to = EXCLUDED.valid_to
  RETURNING *
)
INSERT INTO public.audit_events (
  event_type, actor_id, actor_type, target_type, target_id, action, before_state, after_state
)
SELECT 'guard.authority.granted', :'by', 'system', 'authority', authority_id::text, 'grant',
  (SELECT state FROM before), to_jsonb(entry) FROM entry;
SQL
}

case "$command" in
  agent)
    set_entry agent "$agent" initiating_agent C
    echo "✓ $agent may ask for $actions until the end of $until${limit:+, up to $limit $currency}"
    ;;

  approver)
    [ "$other" != "$agent" ] || die "$agent cannot approve what it asks for itself"
    set_entry human_approver "$other" approver A
    echo "✓ $other may approve $actions for $agent until the end of $until${limit:+, up to $limit $currency}"
    ;;

  admin-key)
    # An account of its own in the agent's organization, so that the agent's key never
    # gets this permission. It is named in every passkey it enrolls.
    [ "$(query name="$other" organization="$organization" <<'SQL'
SELECT count(*) FROM public.entities
WHERE entity_id = :'name' AND (organization_id, metadata ->> 'airgap') IS DISTINCT FROM (:'organization', 'admin-key');
SQL
    )" = 0 ] || die "$other is the name of another account"
    key="$(new_key)"
    query name="$other" organization="$organization" by="$by" prefix="${key:0:16}" hash="$(hash_of "$key")" <<'SQL'
INSERT INTO public.entities (entity_id, organization_id, owner_id, display_name, entity_type, description, metadata)
VALUES (:'name', :'organization', 'ep_owner_' || gen_random_uuid(), :'name', 'service_provider',
  'Enrolls the passkeys of approvers', '{"airgap": "admin-key"}')
ON CONFLICT (entity_id) DO NOTHING;
UPDATE public.api_keys SET revoked_at = now(), revocation_reason = 'replaced by authority.sh admin-key'
WHERE entity_id = (SELECT id FROM public.entities WHERE entity_id = :'name') AND revoked_at IS NULL;
INSERT INTO public.api_keys (entity_id, key_hash, key_prefix, label, permissions)
SELECT id, :'hash', :'prefix', 'Enrolls approvers', '["approver.enroll"]' FROM public.entities WHERE entity_id = :'name';
INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state)
VALUES ('airgap.admin_key.issued', :'by', 'system', 'entity', :'name', 'issue_key',
  jsonb_build_object('organization_id', :'organization', 'key_prefix', :'prefix', 'permissions', '["approver.enroll"]'::jsonb));
SQL
    echo "✓ $other can enroll approvers for $agent with this key. It is shown only now:" >&2
    echo "$key"
    ;;

  agent-key)
    # Without permissions of its own, a key gets what a key from registration has.
    key="$(new_key)"
    query name="$agent" organization="$organization" by="$by" prefix="${key:0:16}" hash="$(hash_of "$key")" <<'SQL'
UPDATE public.api_keys SET revoked_at = now(), revocation_reason = 'replaced by authority.sh agent-key'
WHERE entity_id = (SELECT id FROM public.entities WHERE entity_id = :'name') AND revoked_at IS NULL;
INSERT INTO public.api_keys (entity_id, key_hash, key_prefix, label)
SELECT id, :'hash', :'prefix', 'Default key' FROM public.entities WHERE entity_id = :'name';
INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state)
VALUES ('airgap.agent_key.issued', :'by', 'system', 'entity', :'name', 'issue_key',
  jsonb_build_object('organization_id', :'organization', 'key_prefix', :'prefix'));
SQL
    echo "✓ $agent has a new API key, and the old one has stopped working. It is shown only now:" >&2
    echo "$key"
    ;;

  end)
    type=agent
    [ -z "${other:-}" ] || type=human_approver
    ended="$(query type="$type" subject="${other:-$agent}" organization="$organization" by="$by" <<'SQL'
WITH entry AS (
  UPDATE public.authorities SET status = 'revoked', revoked_at = now()
  WHERE organization_id = :'organization' AND subject_type = :'type' AND subject_ref = :'subject' AND status = 'active'
  RETURNING *
), passkeys AS (
  UPDATE public.approver_credentials SET revoked_at = now()
  WHERE :'type' = 'human_approver' AND organization_id = :'organization' AND approver_id = :'subject' AND revoked_at IS NULL
  RETURNING credential_id
), recorded AS (
  INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state)
  SELECT 'guard.authority.revoked', :'by', 'system', 'authority', :'subject', 'end', jsonb_build_object(
    'organization_id', :'organization', 'authorities', (SELECT coalesce(jsonb_agg(authority_id), '[]') FROM entry),
    'passkeys', (SELECT coalesce(jsonb_agg(credential_id), '[]') FROM passkeys))
  WHERE EXISTS (SELECT FROM entry) OR EXISTS (SELECT FROM passkeys)
)
SELECT (SELECT count(*) FROM entry) || ' ' || (SELECT count(*) FROM passkeys);
SQL
    )"
    # Each agent has an organization of its own, with its own entries and passkeys.
    others=""
    if [ -n "${other:-}" ]; then
      others="$(query subject="$other" organization="$organization" <<'SQL'
SELECT entity_id FROM public.entities AS agent
WHERE organization_id <> :'organization' AND status = 'active' AND metadata ->> 'airgap' IS DISTINCT FROM 'admin-key' AND (
  EXISTS (SELECT FROM public.approver_credentials AS passkey WHERE passkey.organization_id = agent.organization_id
    AND passkey.approver_id = :'subject' AND passkey.revoked_at IS NULL)
  OR EXISTS (SELECT FROM public.authorities AS entry WHERE entry.organization_id = agent.organization_id
    AND entry.subject_type = 'human_approver' AND entry.subject_ref = :'subject' AND entry.status = 'active'
    AND (entry.valid_to IS NULL OR entry.valid_to > now())))
ORDER BY 1;
SQL
      )"
    fi
    if [ "$ended" != "0 0" ]; then
      if [ -n "${other:-}" ]; then
        echo "✓ $other can no longer approve for $agent. Passkeys ended: ${ended#* }"
      else
        echo "✓ $agent can no longer ask for anything"
      fi
    fi
    if [ -n "$others" ]; then
      echo "! $other still has a passkey, or may still approve, for other agents. To end that too:"
      while read -r name; do echo "    ./authority.sh end $name $other"; done <<<"$others"
    fi
    [ "$ended" != "0 0" ] || die "nothing in force for ${other:-$agent}${other:+ with $agent}"
    ;;

  list)
    format=(-P footer=off -P null=-)
    query organization="$organization" <<'SQL'
SELECT CASE subject_type WHEN 'agent' THEN 'may ask' ELSE 'may approve' END AS "entry", subject_ref AS "who",
  array_to_string(action_scopes, E'\n') AS "actions", max_amount_usd || ' ' || currency AS "limit",
  to_char(valid_from AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS "from (UTC)",
  to_char(valid_to AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS "until (UTC)",
  CASE WHEN status <> 'active' THEN 'ended' WHEN valid_from > now() THEN 'not yet' WHEN valid_to <= now() THEN 'over' ELSE 'in force' END AS "state"
FROM public.authorities WHERE organization_id = :'organization' ORDER BY subject_type, subject_ref;
SELECT entity.entity_id AS "can enroll approvers", key.key_prefix || '…' AS "key", to_char(key.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS "made (UTC)"
FROM public.entities AS entity JOIN public.api_keys AS key ON key.entity_id = entity.id AND key.revoked_at IS NULL
WHERE entity.organization_id = :'organization' AND key.permissions ?| '{admin,approver.enroll}' ORDER BY 1;
SELECT approver_id AS "passkey of", attested_by AS "enrolled by", to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS "on (UTC)", public_key_spki AS "public key"
FROM public.approver_credentials WHERE organization_id = :'organization' AND revoked_at IS NULL ORDER BY 1, created_at;
SQL
    ;;
esac
