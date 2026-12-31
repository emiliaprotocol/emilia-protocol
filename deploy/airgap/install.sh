#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# install.sh — install EP on the ISOLATED host from the bundle. No network.
#
# Run from inside the unpacked bundle directory. Loads images, prepares the
# database, brings up the internal-only stack, and runs verify.sh. Safe to run
# again, also from a newer bundle: it applies only what is missing.
#
# Usage:  ./install.sh

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

compose() { docker compose --env-file .env.airgap -f docker-compose.airgap.yml "$@"; }
# Runs SQL from standard input as the database superuser. Secrets go this way
# too, so that they never appear in a process list.
db() {
  compose exec -T -e PGOPTIONS='-c client_min_messages=warning' db \
    psql -qX -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"
}

echo "▸ Preflight…"
command -v docker >/dev/null || { echo "✗ docker not found on this host"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "✗ 'docker compose' v2 required"; exit 1; }
[ -f images.tar ] || { echo "✗ images.tar missing — incomplete bundle"; exit 1; }
[ -f .env.airgap ] || { echo "✗ create .env.airgap from .env.airgap.example first"; exit 1; }
# Every secret of the install is in this file, also in one copied for an upgrade.
chmod 600 .env.airgap
if grep -q 'CHANGE_ME' .env.airgap; then
  echo "✗ .env.airgap still contains CHANGE_ME placeholders. See 'Install' in README.md."; exit 1;
fi
# A later line wins without a word, and a new EP_SECRET_KEY cannot read what the
# first one has sealed.
for name in POSTGRES_PASSWORD POSTGREST_DB_PASSWORD SUPABASE_JWT_SECRET SUPABASE_SERVICE_ROLE_KEY \
  SUPABASE_ANON_KEY EP_COMMIT_SIGNING_KEY EP_SECRET_KEY EP_AGENT_RECORD_CREATION_CAPABILITY CRON_SECRET; do
  [ "$(grep -cE "^[[:space:]]*(export[[:space:]]+)?$name=" .env.airgap)" -le 1 ] || {
    echo "✗ $name is set twice in .env.airgap. Keep the line that the install was made with, the first as a rule, and delete the other."; exit 1;
  }
done
# shellcheck disable=SC1091
set -a; . ./.env.airgap; set +a
require() {
  [[ "${!1:-}" =~ $2 ]] || {
    echo "✗ $1 in .env.airgap is missing or malformed. See '${3:-The secrets}' in README.md."; exit 1;
  }
}
require POSTGRES_USER '^[a-z_][a-z0-9_]*$'
require POSTGRES_PASSWORD '.'
require POSTGRES_DB '^[a-z_][a-z0-9_]*$'
require POSTGREST_DB_PASSWORD '^[0-9a-f]{32,}$'
require SUPABASE_JWT_SECRET '^.{32,}$'
require SUPABASE_SERVICE_ROLE_KEY '^[^.]+\.[^.]+\.[^.]+$'
require SUPABASE_ANON_KEY '^[^.]+\.[^.]+\.[^.]+$'
require EP_COMMIT_SIGNING_KEY '^[A-Za-z0-9+/]{43}=$'
require EP_SECRET_KEY '^[0-9a-f]{64}$'
require EP_AGENT_RECORD_CREATION_CAPABILITY '^earc1_[0-9a-f]{64}$'
require CRON_SECRET '^[!-~]{16,}$'
# The address for browsers: all four settings or none. A mistake here would show only
# when somebody's browser refuses the passkey.
if [ -n "${WEBAUTHN_ORIGIN:-}${WEBAUTHN_RP_ID:-}${EP_PUBLIC_BASE_URL:-}${NEXT_PUBLIC_APP_URL:-}" ]; then
  for name in WEBAUTHN_ORIGIN EP_PUBLIC_BASE_URL NEXT_PUBLIC_APP_URL; do
    require "$name" '^https://[a-z0-9.-]+(:[0-9]+)?$' 'Let a person approve'
    # A browser leaves the default port out of the address it reports for a passkey.
    [[ ! "${!name}" =~ :0*443$ ]] || {
      echo "✗ $name in .env.airgap names port 443, which is the port of https anyway. Leave ':443' out."; exit 1;
    }
  done
  [[ "$EP_PUBLIC_BASE_URL" == "$WEBAUTHN_ORIGIN" && "$NEXT_PUBLIC_APP_URL" == "$WEBAUTHN_ORIGIN" ]] || {
    echo "✗ WEBAUTHN_ORIGIN, EP_PUBLIC_BASE_URL and NEXT_PUBLIC_APP_URL in .env.airgap have to be the same address."; exit 1;
  }
  require WEBAUTHN_RP_ID '^[a-z0-9.-]*[a-z][a-z0-9.-]*$' 'Let a person approve'
  host="${WEBAUTHN_ORIGIN#*://}"
  [[ ".${host%%:*}" == *".$WEBAUTHN_RP_ID" ]] || {
    echo "✗ WEBAUTHN_RP_ID in .env.airgap has to be the host name in WEBAUTHN_ORIGIN, or a domain above it."; exit 1;
  }
fi

echo "▸ Loading images (offline)…"
docker load -i images.tar

echo "▸ Starting database…"
compose up -d --wait db

echo "▸ Preparing roles and extensions…"
db < sql/platform.sql
db < sql/roles.sql

echo "▸ Applying migrations…"
db <<'SQL'
CREATE SCHEMA IF NOT EXISTS ep_install;
CREATE TABLE IF NOT EXISTS ep_install.migrations (
  file TEXT PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
SQL
applied="$(db -At -c 'SELECT file FROM ep_install.migrations' </dev/null)"
skipped="$(awk '!/^#/ && NF { print $1 }' skip-migrations.txt)"
count=0
for path in migrations/*.sql; do
  file="$(basename "$path")"
  if grep -qxF -- "$file" <<<"$applied"; then continue; fi
  if grep -qxF -- "$file" <<<"$skipped"; then
    echo "    skipped, for the hosted database only: $file"; continue
  fi
  # One transaction for the migration and its record. (An older file or two
  # commit by themselves, just before the record.)
  { cat "$path"; printf "\n;RESET ROLE;\nINSERT INTO ep_install.migrations (file) VALUES ('%s');\n" "$file"; } \
    | db --single-transaction -f - || { echo "✗ migration failed: $file"; exit 1; }
  count=$((count + 1))
done
echo "    $count applied"

echo "▸ Setting up the rate limiter, the passwords and the creation capability…"
db < sql/rate-limit.sql
# psql takes the superuser's password from the container's environment and quotes it.
# Without this, a new password would not replace the one the database was made with.
db >/dev/null <<SQL
\getenv superuser_password POSTGRES_PASSWORD
ALTER ROLE $POSTGRES_USER PASSWORD :'superuser_password';
ALTER ROLE authenticator PASSWORD '$POSTGREST_DB_PASSWORD';
SELECT public.configure_agent_record_creation_capability('$EP_AGENT_RECORD_CREATION_CAPABILITY');
NOTIFY pgrst, 'reload schema';
SQL

echo "▸ Starting REST + app…"
compose up -d rest app

echo "▸ Verifying…"
./verify.sh

echo "✓ EP is running, air-gapped, on http://${EP_AIRGAP_APP_ADDRESS:-172.30.250.10}:3000 (from this host only)"
