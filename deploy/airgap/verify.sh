#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# verify.sh — post-install smoke test on the isolated host.
#   1. the app is ready: /api/health, reached from this host
#   2. the rate limiter admits a write, which then fails for want of an API key
#   3. EP's receipt verification runs with NO network (the core property)
#   4. no container has egress (the air-gap is real): Docker keeps every network
#      they are on internal, and the app container cannot reach the internet

set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"
# shellcheck disable=SC1091
[ -f .env.airgap ] && { set -a; . ./.env.airgap; set +a; }
APP="http://${EP_AIRGAP_APP_ADDRESS:-172.30.250.10}:3000"
compose() { docker compose --env-file .env.airgap -f docker-compose.airgap.yml "$@"; }
fail=0
say() { printf '  %s %s\n' "$1" "$2"; }

echo "▸ 1/4 App readiness…"
# The app keeps a result for up to 30 seconds, so allow for a first check that
# came before the database API was up.
health=""
for _ in $(seq 1 45); do
  health="$(curl -s --noproxy '*' --max-time 5 -w ' %{http_code}' "$APP/api/health" 2>/dev/null)"
  [ "$health" = '{"status":"ready"} 200' ] && break
  sleep 2
done
if [ "$health" = '{"status":"ready"} 200' ]; then
  say "✓" "$APP/api/health is ready"
else
  say "✗" "$APP/api/health is not ready (last answer: ${health:-none})"; fail=1
fi

echo "▸ 2/4 Writes pass the rate limiter…"
write="$(curl -s --noproxy '*' --max-time 10 -o /dev/null -w '%{http_code}' \
  -X POST -H 'content-type: application/json' -d '{}' "$APP/api/handshake" 2>/dev/null)"
if [ "$write" = 401 ]; then
  say "✓" "a write without an API key gets past the limiter and is refused with 401"
else
  say "✗" "a write without an API key got $write, not 401"; fail=1
fi

echo "▸ 3/4 Offline receipt verification…"
if offline="$(./verify-offline.sh 2>&1)"; then
  say "✓" "receipts verify with no network (verify-offline.sh)"
else
  say "✗" "offline verification failed:"; echo "$offline"; fail=1
fi

echo "▸ 4/4 Egress is blocked (air-gap is real)…"
# On a host that is itself cut off, the attempt below fails whatever the network is
# like. So ask Docker first, for every network that a container of this install is on.
networks="$(compose ps -q 2>/dev/null | xargs -r docker inspect \
  -f '{{range $name, $network := .NetworkSettings.Networks}}{{println $name}}{{end}}' 2>/dev/null | sort -u | xargs)"
# shellcheck disable=SC2086
if [ -z "$networks" ] || ! open="$(docker network inspect -f '{{if not .Internal}}{{.Name}}{{end}}' $networks 2>/dev/null | xargs)"; then
  say "✗" "could not ask Docker about the networks of this install"; fail=1
elif [ -n "$open" ]; then
  say "✗" "a container is on a network that leads off this host: $open"; fail=1
else
  say "✓" "Docker gives the containers no route off this host (internal network: $networks)"
fi
# From inside the app container, any attempt to reach the outside must fail.
# Only exit code 7 is that failure; any other means the check did not run.
compose exec -T app node -e "fetch('http://1.1.1.1',{signal:AbortSignal.timeout(3000)}).then(()=>process.exit(0)).catch(()=>process.exit(7))" >/dev/null 2>&1
case $? in
  7) say "✓" "the app container cannot reach the internet" ;;
  0) say "✗" "app container reached the internet — network is NOT air-gapped"; fail=1 ;;
  *) say "✗" "could not run the egress check in the app container"; fail=1 ;;
esac

echo
if [ "$fail" -eq 0 ]; then echo "✓ Air-gap verification PASSED"; else echo "✗ Air-gap verification FAILED"; fi
exit "$fail"
