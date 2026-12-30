#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# test-install.sh — install the air-gap bundle on a Docker host and use it.
#
# Follows README.md from the tarball to an action that a person has approved. The
# commands come out of the README.md in the bundle, so what is tested is what a
# reader types. In between it checks what a reader would not see: that the install
# keeps what is written to it, that it answers as the quick start guide and the API
# reference say, that its rate limiter outlives a restart, that a healthy check
# causes no server error at the database API, that install.sh can run again and puts
# new passwords into force, and that verify.sh notices a way out. CI runs this in the
# docker-build job.
#
# Needs Docker, Node.js (22.18 or newer, for a .ts file), `npm ci` and jq. Uses its
# own project, network and volume, and removes them at the end.
#
# Usage:  deploy/airgap/test-install.sh [bundle.tar.gz]     (default: build one)

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
export COMPOSE_PROJECT_NAME=ep-airgap-test
ADDRESS=172.30.251.10
APP="http://$ADDRESS:3000"

WORK="$(mktemp -d)"
BUILT=""
compose() { docker compose --env-file .env.airgap -f docker-compose.airgap.yml "$@"; }
cleanup() {
  status=$?
  [ -z "${BROWSER_PID:-}" ] || kill "$BROWSER_PID" 2>/dev/null || true
  [ -f .env.airgap ] && {
    [ "$status" -eq 0 ] || compose logs --tail 40 2>&1 || true
    compose down --volumes --timeout 5 >/dev/null 2>&1 || true
  }
  cd "$ROOT" && rm -rf "$WORK"
  [ -n "$BUILT" ] && rm -f "$BUILT" "$BUILT.sha256"
  [ "$status" -eq 0 ] || echo "✗ Air-gap install test FAILED"
}
trap cleanup EXIT

step() { echo; echo "■ $1"; }
ok() { echo "  ✓ $1"; }
die() { echo "  ✗ $1"; exit 1; }
# expect <text> <answer>: fails unless the answer contains the text.
expect() { [[ "$2" == *"$1"* ]] || die "expected $1, but the answer was: $2"; }
# json <expression over r>: evaluates it on the JSON from standard input.
json() { node -e "let t='';process.stdin.on('data',c=>t+=c).on('end',()=>{const r=JSON.parse(t);console.log($1)})"; }
sql() { compose exec -T db psql -qXAt -v ON_ERROR_STOP=1 -U ep -d emilia -c "$1" </dev/null; }
# post <path> <body>: prints the answer, and fails unless it is a success.
post() {
  curl -sS --fail-with-body --noproxy '*' --max-time 20 -D "$WORK/headers" -X POST \
    -H "authorization: Bearer ${KEY:-}" -H 'content-type: application/json' -d "$2" "$APP$1"
}
remaining() { tr -d '\r' < "$WORK/headers" | awk -F': ' 'tolower($1) == "x-ratelimit-remaining" { print $2 }'; }
restart_app() {
  compose up -d --force-recreate --wait app >/dev/null 2>&1 || die "the app did not become healthy again"
}
# readme <heading> [n]: the nth code block under that heading of the bundle's
# README.md, for this test's address, directory and date. Lines with "..." are left
# out: there the reader fills in what an earlier answer said, and so does this test.
readme() {
  local commands
  commands="$(awk -v heading="$1" -v wanted="${2:-1}" '
    /^ *```/ { fence = !fence; if (fence && here) count++; next }
    !fence && /^#+ / { here = (substr($0, index($0, " ") + 1) == heading) }
    fence && here && count == wanted && !/\.\.\./ { sub(/^  /, ""); print }
  ' "$README" | sed -e "s/172\.30\.250\.10/$ADDRESS/g" -e "s#/opt/ep-airgap-<version>#$WORK/$NAME#g" \
    -e "s/ep-airgap-<version>/$NAME/g" -e "s/2027-12-31/$(date -u -d '+1 year' +%F)/g")"
  [ -n "$commands" ] || die "README.md has no code block ${2:-1} under '$1'"
  echo "$commands"
}
# follow <heading> [n] [sed script]: runs that block here, or the lines sed leaves.
follow() {
  local commands
  commands="$(readme "$1" "${2:-1}")" || { echo "$commands"; exit 1; }
  eval "$(sed "${3:-}" <<<"$commands")"
}

if [ $# -gt 0 ]; then
  BUNDLE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
else
  step "Building the bundle"
  "$HERE/bundle.sh" install-test
  BUILT="$ROOT/dist/ep-airgap-install-test.tar.gz"
  BUNDLE="$BUILT"
fi
NAME="$(basename "$BUNDLE" .tar.gz)"
README="$WORK/README.md"
tar -xzOf "$BUNDLE" "$NAME/README.md" > "$README"
INSTALL="Install (isolated host)"
APPROVE="Let a person approve"

step "Unpacking it and making the secrets, as README.md says"
cd "$WORK" && ln -s "$BUNDLE" "$NAME.tar.gz"
follow "$INSTALL" 1 '$d'
[ "$PWD" = "$WORK/$NAME" ] || die "the bundle does not unpack into one directory of its name"
[ "$(stat -c %a .env.airgap)" = 600 ] || die "others can read .env.airgap"
{ echo "EP_AIRGAP_SUBNET=172.30.251.0/24"; echo "EP_AIRGAP_APP_ADDRESS=$ADDRESS"
  readme "$APPROVE" 1; } >> .env.airgap
cp .env.airgap "$WORK/env"
ok "a complete .env.airgap that only its owner can read"

step "install.sh refuses an incomplete configuration"
refuses() { ./install.sh >/dev/null 2>&1 && die "it accepted $1"; ok "$1"; }
cp .env.airgap.example .env.airgap; refuses "the placeholders"
for secret in EP_COMMIT_SIGNING_KEY EP_SECRET_KEY EP_AGENT_RECORD_CREATION_CAPABILITY CRON_SECRET; do
  grep -v "^$secret=" "$WORK/env" > .env.airgap; refuses "no $secret"
done
sed 's#^WEBAUTHN_ORIGIN=.*#&/#' "$WORK/env" > .env.airgap; refuses "an address that no browser would send"
sed 's#^WEBAUTHN_RP_ID=.*#WEBAUTHN_RP_ID=emiliaprotocol.ai#' "$WORK/env" > .env.airgap; refuses "passkeys for another domain"
[ -z "$(compose ps -aq 2>/dev/null)" ] || die "it started a container before refusing"

step "Installing, including its own verify.sh"
cat "$WORK/env" > .env.airgap
chmod 644 .env.airgap
follow "$INSTALL" 1 '$!d'
[ "$(stat -c %a .env.airgap)" = 600 ] || die "others can read .env.airgap"
compose up -d --wait app >/dev/null 2>&1 || die "the container health check does not pass"
ok "Docker reports the app as healthy"
post /api/arena/sessions '{"agent_name":"install test"}' >/dev/null || die "the app cannot seal a secret"
ok "the app seals what it may not store in the clear"

step "The first API key, as README.md says"
doors=(/api/entities/register /api/pilot/sandbox/provision)
for door in "${doors[@]}"; do expect self_serve_registration_disabled "$(post "$door" '{}' 2>&1 || true)"; done
ok "nobody gets a key by default"
KEY="$(follow "The first API key" 2>/dev/null | grep '^{' | json 'r.api_key')"
[[ "$KEY" == ep_live_* ]] || die "no API key"
for door in "${doors[@]}"; do expect self_serve_registration_disabled "$(post "$door" '{}' 2>&1 || true)"; done
ok "one key, and registration is closed again"

step "The quick start guide and the API reference"
# Registration is open for this, because each of these registers its own accounts.
# They send about as many requests as one address may, so the counts start anew
# after each.
export EP_ENABLE_PUBLIC_ENTITY_REGISTRATION=true
restart_app
for check in quick-start handshake-gate api-reference commit-receipt entity-ids delegation-limit; do
  EP_BASE="$APP" \
  EP_TEST_PSQL="docker compose --env-file .env.airgap -f docker-compose.airgap.yml exec -T db psql -qXAt -v ON_ERROR_STOP=1 -U ep -d emilia" \
    node "$ROOT/tests/running-service/$check.mjs" > "$WORK/$check" 2>&1 \
    || { cat "$WORK/$check"; die "tests/running-service/$check.mjs failed"; }
  sql "DELETE FROM rate_limit_private.buckets"
done
unset EP_ENABLE_PUBLIC_ENTITY_REGISTRATION
restart_app
ok "every command of the quick start guide gets the answer that the guide shows"
ok "an accepted handshake passes the gate once, and only for the entity that started it"
ok "the handshake endpoints and the gate answer as openapi.yaml and the API examples say"
ok "a commit is fulfilled only by a receipt that exists and is about its entity"
ok "no entity ID has the form of a row ID"
ok "the value limit of a delegation holds at the gate and at commit issuance"

step "A write"
policy="$(sql "SELECT policy_id FROM handshake_policies WHERE mode = 'mutual' AND status = 'active' LIMIT 1")"
new_handshake() {
  post /api/handshake "{\"mode\":\"mutual\",\"policy_id\":\"$policy\",\"action_type\":\"transact\",\"parties\":[{\"role\":\"initiator\",\"entity_ref\":\"payments-agent\"},{\"role\":\"responder\",\"entity_ref\":\"counterparty\"}]}"
}
handshake="$(new_handshake | json 'r.handshake_id')"
[ "$(sql "SELECT status FROM handshakes WHERE handshake_id = '$handshake'")" = initiated ] || die "the handshake was not stored"
ok "a handshake is accepted and stored"
# Rejected, because nobody has presented anything. What counts is that the
# verdict is reached and stored.
[ "$(post "/api/handshake/$handshake/verify" '{}' | json 'r.outcome')" = rejected ] || die "the handshake was not verified"
[ "$(sql "SELECT outcome FROM handshake_results WHERE handshake_id = '$handshake'")" = rejected ] || die "the verdict was not stored"
ok "its verification reaches a verdict and stores it"

step "A person approves, as README.md says"
AGENT_KEY="$KEY"
answer="$WORK/answer"
ask_for_change() { follow "$APPROVE" 3 > "$answer"; }
ask_for_change
expect authority_unresolved "$(cat "$answer")"
ok "nobody may ask before authority.sh says so"
ADMIN_KEY="$(follow "$APPROVE" 2 2>/dev/null | grep '^ep_live_')"
expect 'approver.enroll or admin required' "$(post /api/v1/approvers/webauthn/register-options '{"approver_id":"jane.chen"}' 2>&1 || true)"
ok "the agent's own key cannot enroll an approver"
# The approver, her browser and the reverse proxy.
coproc BROWSER { exec node --no-warnings "$HERE/test-approver.mjs" "$APP" "$(sed -n 's/^WEBAUTHN_ORIGIN=//p' .env.airgap)"; }
browser() { echo "$*" >&"${BROWSER[1]}"; local line; read -r line <&"${BROWSER[0]}"; echo "$line"; }
expect '"enrolled":true' "$(browser enroll "$ADMIN_KEY" jane.chen)"
ok "jane.chen enrolls a passkey with the administrator's key"
./authority.sh admin-key payments-agent it-security >/dev/null 2>&1
expect 'Authentication failed' "$(KEY="$ADMIN_KEY" post /api/v1/approvers/webauthn/register-options '{"approver_id":"jane.chen"}' 2>&1 || true)"
ok "a new administrator's key ends the old one"
# Takes the answer about an action that needs a person, and asks jane.chen for it.
ask_jane() {
  expect '"signoff_required":true' "$(cat "$answer")"
  receipt_id="$(json r.receipt_id < "$answer")"; action_hash="$(json r.action_hash < "$answer")"
  follow "$APPROVE" 4 > "$answer"
  signoff="$(json r.signoff_id < "$answer")"
}
approve_change() {
  ask_for_change
  ask_jane
  expect signoff_required "$(follow "$APPROVE" 5)"
  expect '"decision":"approved"' "$(browser approve "$signoff" jane.chen NW-778-4021)"
}
approve_change
ok "a changed bank account needs a person, cannot be used before, and jane.chen approves it"
expect '"status":"consumed"' "$(follow "$APPROVE" 5)"
expect receipt_already_consumed "$(follow "$APPROVE" 5)"
ok "the approval works once"
follow "$APPROVE" 6
export operator_key approver_key
operator_key="$(curl -sS --noproxy '*' "$APP/.well-known/ep-keys.json" | json 'r.operator_signing_keys["ep-signing-key-1"].public_key')"
approver_key="$(./authority.sh list payments-agent | awk '$1 == "jane.chen" { print $NF }')"
# In a container without any network, and once more with a changed account number.
offline() { docker run --rm --network none -v "$PWD:/bundle:ro" -w /bundle -e operator_key -e approver_key emilia-protocol:airgap sh -c "$1" 2>&1; }
verified="$(offline "$(readme "$APPROVE" 7)")" || die "the evidence does not verify: $verified"
[ "$(grep -c '^✅ VERIFIED' <<<"$verified")" = 2 ] || die "the evidence does not verify: $verified"
sed -i 's/NW-778-4021/NW-778-4022/' receipt.json
expect 'NOT VERIFIED — receipt' "$(offline "$(readme "$APPROVE" 7)" || true)"
ok "both signatures verify without a network, and a changed receipt does not"
# A payment states an amount, so an entry can limit it.
payment="{\"action_type\":\"large_payment_release\",\"target_resource_id\":\"pay-1\",\"payment_instruction_id\":\"pay-1\",\"amount\":1001,\"currency\":\"USD\"}"
entry() { ./authority.sh "$@" --actions large_payment_release --until "$(date -u -d '+1 year' +%F)" >/dev/null; }
entry agent payments-agent --limit 1001 --from "$(date -u -d '+2 days' +%F)"
expect authority_not_yet_valid "$(ask /api/v1/trust-receipts "$payment")"
entry agent payments-agent --limit 1000
expect authority_amount_exceeded "$(ask /api/v1/trust-receipts "$payment")"
entry agent payments-agent --limit 1001
ask /api/v1/trust-receipts "$payment" > "$answer"
ask_jane
ok "an agent's entry holds from its first day and up to its limit"
entry approver payments-agent jane.chen --limit 1000
expect over_ceiling "$(browser approve "$signoff" jane.chen 1001)"
entry approver payments-agent jane.chen --limit 1001
expect '"decision":"approved"' "$(browser approve "$signoff" jane.chen 1001)"
entry approver payments-agent jane.chen --limit 1000
expect over_ceiling "$(follow "$APPROVE" 5)"
entry approver payments-agent jane.chen --limit 1001
expect '"status":"consumed"' "$(follow "$APPROVE" 5)"
ok "an approver's entry holds up to its limit, before the passkey and after"
follow "$APPROVE" 2 >/dev/null 2>&1
approve_change
./authority.sh end payments-agent jane.chen >/dev/null
expect credential_invalid "$(follow "$APPROVE" 5)"
ok "an approval that nobody has used ends with the approver"

step "Scheduled jobs, as README.md says"
jobs=0
while read -r line; do
  if [[ "$line" =~ ^[A-Z]+= ]]; then export "${line?}"; continue; fi
  read -r _ _ _ _ _ job <<<"$line"
  sh -c "$job" || die "this job does not run: $job"
  jobs=$((jobs + 1))
done < <(readme "Scheduled jobs")
[ "$jobs" = 3 ] || die "expected three jobs, found $jobs"
ok "all $jobs of them run"

step "The rate limiter outlives a restart"
new_handshake >/dev/null; before="$(remaining)"
restart_app
new_handshake >/dev/null; after="$(remaining)"
[ "$after" -eq $((before - 1)) ] || die "$before requests were left before the restart and $after after it"
ok "$before requests left, restart, $after left"

step "The database API"
compose exec -T app node -e "
  const get = (path, init) => fetch('http://rest:3000' + path, init).then((r) => r.status);
  Promise.all([...['/entities', '/api_keys', '/handshakes'].map((path) => get(path)), get('/rpc/resolve_authenticated_actor', {
    method: 'POST', body: '{\"p_key_hash\":\"none\"}', headers: { 'content-type': 'application/json' },
  })]).then((seen) => process.exit(seen.every((status) => status === 401) ? 0 : 1));" \
  || die "a request without a token can read a table or look up an API key"
ok "refuses requests without a token"
# The restart above cleared the app's stored result, so this is a full check.
[ "$(curl -sS --noproxy '*' --max-time 10 "$APP/api/health")" = '{"status":"ready"}' ] || die "the app is not ready"
# PostgREST logs a request only when it answers with a server error. Cause one,
# to know that the log is complete up to here and does show them.
compose exec -T app node -e "
  fetch('http://rest:3000/rpc/read_agent_record_public', {
    method: 'POST', body: '{\"p_record_id\":\"none\"}',
    headers: { 'content-type': 'application/json', authorization: 'Bearer ' + process.env.SUPABASE_SERVICE_ROLE_KEY },
  }).then((r) => process.exit(r.status === 500 ? 0 : 1));" || die "the control request did not cause a server error"
for _ in $(seq 1 20); do
  errors="$(compose logs --no-log-prefix rest 2>/dev/null | grep -E '" 5[0-9][0-9] ' || true)"
  [ -n "$errors" ] && break
  sleep 0.5
done
[ "$(wc -l <<<"$errors")" -eq 1 ] && [[ "$errors" == *read_agent_record_public* ]] \
  || die "expected the deliberate server error and no other, but the log shows: ${errors:-none}"
ok "a healthy check causes no server error"

step "The upgrade command, as README.md says"
grep -v '^CRON_SECRET=' .env.airgap > "$WORK/older"
cat "$WORK/older" > .env.airgap
follow Later 1 2>/dev/null
[ "$(grep -c '^CRON_SECRET=' .env.airgap)" = 1 ] || die "CRON_SECRET was not added"
cmp -s <(grep '=' "$WORK/older") <(grep -v '^CRON_SECRET=' .env.airgap | grep '=') || die "it changed a line that was there"
ok "it adds the secret that is missing and nothing else"

step "New tokens, as README.md says, and new passwords"
cp .env.airgap "$WORK/env"
follow Later 2 '$d'
for name in SUPABASE_SERVICE_ROLE_KEY SUPABASE_ANON_KEY; do
  [ "$(grep -c "^$name=" .env.airgap)" = 1 ] && ! grep -qxF "$(grep "^$name=" .env.airgap)" "$WORK/env" || die "$name was not renewed"
done
replaced='^(POSTGREST_DB_PASSWORD|EP_AGENT_RECORD_CREATION_CAPABILITY|CRON_SECRET)='
grep -vE "$replaced|^POSTGRES_PASSWORD=" .env.airgap > "$WORK/kept"
{ cat "$WORK/kept"; node scripts/airgap-keys.mjs 2>/dev/null | grep -E "$replaced"
  echo "POSTGRES_PASSWORD=\"it's new\""; } > .env.airgap
follow Later 2 '$!d' > "$WORK/again" 2>&1 || { cat "$WORK/again"; die "the second run failed"; }
grep -q '^    0 applied$' "$WORK/again" || die "the second run applied migrations again"
[ "$(sql "SELECT count(*) FROM handshakes WHERE handshake_id = '$handshake'")" = 1 ] || die "the handshake is gone"
new_handshake >/dev/null || die "the API key no longer works"
ok "install.sh runs again: nothing to apply, handshake still there, API key still good"
# Over the network, where the database asks for a password.
login() { compose exec -T -e PGPASSWORD="$1" db psql -h db -U ep -d emilia -XAtc 'SELECT 1' </dev/null 2>/dev/null; }
[ "$(login "it's new")" = 1 ] || die "the new superuser password is refused"
! login "$(sed -n 's/^POSTGRES_PASSWORD=//p' "$WORK/env")" >/dev/null || die "the old superuser password still works"
ok "the new superuser password works, and the old one does not"

step "verify.sh notices a way out"
docker network connect bridge "$(compose ps -q app)"
./verify.sh > "$WORK/open" 2>&1 && die "it passed while the app was on an ordinary network"
grep -q 'on a network that leads off this host: bridge$' "$WORK/open" || { cat "$WORK/open"; die "it failed for another reason"; }
ok "a container on an ordinary Docker network"

echo
echo "✓ Air-gap install test PASSED"
