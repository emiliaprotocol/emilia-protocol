#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# audit.sh — STATIC self-containment audit for the air-gap artifact.
#
# Runs with no Docker and no network — a guard you can run in CI. Asserts:
#   1. the stack network is `internal: true` (no egress by construction)
#   2. every compose `image:` is one bundle.sh builds or vendors (no surprise pulls)
#   3. install.sh performs no outbound network fetch
#   4. the files of the bundle, by themselves, make the secrets and pass
#      verify-offline.sh
#   5. every migration a new database skips exists
#
# Usage: deploy/airgap/audit.sh

set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
COMPOSE="$HERE/docker-compose.airgap.yml"
fail=0
ok()   { printf '  ✓ %s\n' "$1"; }
bad()  { printf '  ✗ %s\n' "$1"; fail=1; }

echo "▸ 1/5 Network is internal (no egress)…"
# POSIX classes ([[:space:]]) — portable across GNU and BSD grep.
if grep -qE 'internal:[[:space:]]*true' "$COMPOSE"; then ok "epnet is internal: true"; else bad "epnet is not marked internal: true"; fi

echo "▸ 2/5 Every image is built or vendored (no surprise pulls)…"
# The images bundle.sh saves are the quoted names in its APP_IMAGE and DEP_IMAGES.
while IFS= read -r img; do
  [ -z "$img" ] && continue
  if grep -qF "\"$img\"" "$HERE/bundle.sh"; then ok "image $img is in the bundle"; else bad "image $img is NOT in the bundle manifest"; fi
done < <(awk '/^[[:space:]]*image:[[:space:]]/{print $2}' "$COMPOSE")

echo "▸ 3/5 install.sh has no outbound network fetch…"
if grep -nE 'curl|wget|npm (install|ci)|docker pull|fetch\(' "$HERE/install.sh" | grep -vqE '^\s*#'; then
  bad "install.sh appears to perform a network fetch:"; grep -nE 'curl|wget|npm (install|ci)|docker pull' "$HERE/install.sh"
else
  ok "install.sh performs no network fetch"
fi

echo "▸ 4/5 The bundle's files work by themselves…"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
"$HERE/bundle.sh" --files-only "$stage" || bad "the files of the bundle cannot be put together"
(cd "$stage" && node scripts/airgap-keys.mjs >/dev/null 2>&1) \
  && ok "scripts/airgap-keys.mjs makes the secrets" || bad "scripts/airgap-keys.mjs does not run"
if out="$("$stage/verify-offline.sh" 2>&1)"; then ok "verify-offline.sh passes"; else bad "verify-offline.sh fails:"; echo "$out"; fi

echo "▸ 5/5 Skipped migrations exist…"
while IFS= read -r file; do
  if [ -f "$ROOT/supabase/migrations/$file" ]; then ok "$file"; else bad "$file is listed in skip-migrations.txt but does not exist"; fi
done < <(awk '!/^#/ && NF { print $1 }' "$HERE/skip-migrations.txt")

echo
if [ "$fail" -eq 0 ]; then echo "✓ Air-gap self-containment audit PASSED"; else echo "✗ Air-gap self-containment audit FAILED"; fi
exit "$fail"
