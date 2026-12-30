#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# test-install.sh — install the air-gap bundle on a Docker host and use it.
#
# Follows README.md from the tarball to a running install, whose own verify.sh
# must pass, and then checks what that smoke test cannot: that the install keeps
# what is written to it, that it answers as the quick start guide and the API
# reference say, that its rate limiter outlives a restart, that a healthy check
# causes no server error at the database API, and that install.sh can run again.
# CI runs this in the docker-build job.
#
# Needs Docker, Node.js, `npm ci` and jq. Uses its own project, network and
# volume, and removes them at the end.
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

if [ $# -gt 0 ]; then
  BUNDLE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
else
  step "Building the bundle"
  "$HERE/bundle.sh" install-test
  BUILT="$ROOT/dist/ep-airgap-install-test.tar.gz"
  BUNDLE="$BUILT"
fi

step "Unpacking it as README.md says"
tar -C "$WORK" -xzf "$BUNDLE"
cd "$WORK/$(basename "$BUNDLE" .tar.gz)"
ok "one directory, named like the bundle"

step "install.sh refuses an incomplete configuration"
cp .env.airgap.example .env.airgap
./install.sh >/dev/null 2>&1 && die "it accepted the placeholders"
ok "placeholders"
node "$ROOT/scripts/airgap-keys.mjs" > "$WORK/keys" 2>/dev/null
{ grep -v CHANGE_ME .env.airgap.example; cat "$WORK/keys"
  echo "EP_AIRGAP_SUBNET=172.30.251.0/24"; echo "EP_AIRGAP_APP_ADDRESS=$ADDRESS"; } > "$WORK/env"
for secret in EP_COMMIT_SIGNING_KEY EP_AGENT_RECORD_CREATION_CAPABILITY; do
  grep -v "^$secret=" "$WORK/env" > .env.airgap
  ./install.sh >/dev/null 2>&1 && die "it accepted a configuration without $secret"
  ok "no $secret"
done
[ -z "$(compose ps -aq 2>/dev/null)" ] || die "it started a container before refusing"

step "Installing, including its own verify.sh"
cp "$WORK/env" .env.airgap
./install.sh
compose up -d --wait app >/dev/null 2>&1 || die "the container health check does not pass"
ok "Docker reports the app as healthy"

step "The first API key and a write"
post /api/entities/register '{}' >/dev/null 2>&1 && die "registration is open by default"
ok "registration is closed by default"
export EP_ENABLE_PUBLIC_ENTITY_REGISTRATION=true
restart_app
KEY="$(post /api/entities/register \
  '{"entity_id":"enclave-operator","display_name":"Enclave operator","entity_type":"agent","description":"First key of this install"}' \
  | json 'r.api_key')"
# While registration is open, because each of these registers its own accounts.
# They send about as many requests as one address may, so the counts start anew
# after each.
for check in quick-start handshake-gate api-reference commit-receipt entity-ids delegation-limit; do
  EP_BASE="$APP" \
  EP_TEST_PSQL="docker compose --env-file .env.airgap -f docker-compose.airgap.yml exec -T db psql -qXAt -v ON_ERROR_STOP=1 -U ep -d emilia" \
    node "$ROOT/tests/running-service/$check.mjs" > "$WORK/$check" 2>&1 \
    || { cat "$WORK/$check"; die "tests/running-service/$check.mjs failed"; }
  sql "DELETE FROM rate_limit_private.buckets"
done
ok "every command of the quick start guide gets the answer that the guide shows"
ok "an accepted handshake passes the gate once, and only for the entity that started it"
ok "the handshake endpoints and the gate answer as openapi.yaml and the API examples say"
ok "a commit is fulfilled only by a receipt that exists and is about its entity"
ok "no entity ID has the form of a row ID"
ok "the value limit of a delegation holds at the gate and at commit issuance"
unset EP_ENABLE_PUBLIC_ENTITY_REGISTRATION
restart_app
policy="$(sql "SELECT policy_id FROM handshake_policies WHERE mode = 'mutual' AND status = 'active' LIMIT 1")"
new_handshake() {
  post /api/handshake "{\"mode\":\"mutual\",\"policy_id\":\"$policy\",\"action_type\":\"transact\",\"parties\":[{\"role\":\"initiator\",\"entity_ref\":\"enclave-operator\"},{\"role\":\"responder\",\"entity_ref\":\"counterparty\"}]}"
}
handshake="$(new_handshake | json 'r.handshake_id')"
[ "$(sql "SELECT status FROM handshakes WHERE handshake_id = '$handshake'")" = initiated ] || die "the handshake was not stored"
ok "a handshake is accepted and stored"
# Rejected, because nobody has presented anything. What counts is that the
# verdict is reached and stored.
[ "$(post "/api/handshake/$handshake/verify" '{}' | json 'r.outcome')" = rejected ] || die "the handshake was not verified"
[ "$(sql "SELECT outcome FROM handshake_results WHERE handshake_id = '$handshake'")" = rejected ] || die "the verdict was not stored"
ok "its verification reaches a verdict and stores it"

step "The rate limiter outlives a restart"
new_handshake >/dev/null; before="$(remaining)"
restart_app
new_handshake >/dev/null; after="$(remaining)"
[ "$after" -eq $((before - 1)) ] || die "$before requests were left before the restart and $after after it"
ok "$before requests left, restart, $after left"

step "The database API"
compose exec -T app node -e "
  const get = (path, init) => fetch('http://rest:3000' + path, init).then((r) => r.status);
  Promise.all(['/entities', '/api_keys', '/handshakes'].map((path) => get(path))).then((seen) => {
    process.exit(seen.every((status) => status === 401) ? 0 : 1);
  });" || die "a request without a token can read a table"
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

step "install.sh runs again and keeps the data"
./install.sh > "$WORK/again" 2>&1 || { cat "$WORK/again"; die "the second run failed"; }
grep -q '^    0 applied$' "$WORK/again" || die "the second run applied migrations again"
[ "$(sql "SELECT count(*) FROM handshakes WHERE handshake_id = '$handshake'")" = 1 ] || die "the handshake is gone"
ok "nothing to apply, handshake still there"

echo
echo "✓ Air-gap install test PASSED"
