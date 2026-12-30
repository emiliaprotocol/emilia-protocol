#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# bundle.sh — build a self-contained air-gap bundle ON A CONNECTED MACHINE.
#
# Produces a single tarball containing every image, the compose file, the
# migrations, the install/verify scripts, and the env template. Transfer the
# tarball to the isolated host and follow its README.md there — no network required
# at install time.
#
# Usage:  deploy/airgap/bundle.sh [version]
# Output: dist/ep-airgap-<version>.tar.gz  (+ .sha256)
#
#         deploy/airgap/bundle.sh --files-only <directory>
# puts everything but the images into that directory, without Docker (audit.sh).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

stage_files() {
  local to="$1" doc
  cd "$ROOT"
  mkdir -p "$to/migrations" "$to/sql" "$to/scripts"
  cp deploy/airgap/{docker-compose.airgap.yml,.env.airgap.example,skip-migrations.txt} "$to/"
  cp deploy/airgap/{install,verify,verify-offline,authority}.sh "$to/"
  cp supabase/migrations/*.sql "$to/migrations/"
  cp deploy/airgap/sql/*.sql supabase/roles.sql "$to/sql/"
  # Uses nothing but Node.js, so secrets are made and renewed on the isolated host.
  cp scripts/airgap-keys.mjs "$to/scripts/"
  # Offline verification (the core EP property works with no network): the verifier,
  # the vectors, and the files of lib that the runner loads, each at its own path.
  tar --exclude=node_modules -cf - conformance/vectors conformance/runners packages/verify \
    lib/{canonical-json,crypto,strict-json}.js lib/handshake/{binding,invariants}.js \
    lib/authority/{authority-doc,document-proof-join,proof}.js \
    lib/evidence/{admissibility,effect-predicates,evidence-graph}.js | tar -C "$to" -xf -
  echo '{"type":"module"}' > "$to/lib/package.json"
  # README.md links to documents of this repository. Take them along.
  sed 's#](\.\./\.\./docs/#](docs/#g' deploy/airgap/README.md > "$to/README.md"
  for doc in $(grep -o '](docs/[^)#]*' "$to/README.md" | cut -c3- | sort -u); do
    mkdir -p "$to/$(dirname "$doc")"; cp "$doc" "$to/$doc"
  done
}
if [ "${1:-}" = --files-only ]; then
  stage_files "$(mkdir -p "$2" && cd "$2" && pwd)"; exit
fi

cd "$ROOT"
VERSION="${1:-$(node -p "require('./package.json').version" 2>/dev/null || echo dev)}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# The tarball unpacks into one directory of this name.
NAME="ep-airgap-${VERSION}"
STAGE="$WORK/$NAME"
mkdir "$STAGE"
OUT="dist"
mkdir -p "$OUT"

APP_IMAGE="emilia-protocol:airgap"
# Images that make up the air-gapped data plane. Pinned by digest in production;
# tags here for readability.
DEP_IMAGES=(
  "pgvector/pgvector:0.8.7-pg17"
  "postgrest/postgrest:v12.2.3"
)

echo "▸ Building the EP application image ($APP_IMAGE)…"
docker build -t "$APP_IMAGE" -f Dockerfile .

echo "▸ Pulling dependency images (this is the ONLY networked step)…"
# These tags name one release each, so an image that is already here is the same.
for img in "${DEP_IMAGES[@]}"; do
  docker image inspect "$img" >/dev/null 2>&1 || docker pull "$img"
done

echo "▸ Saving images to the bundle…"
docker save "$APP_IMAGE" "${DEP_IMAGES[@]}" -o "$STAGE/images.tar"

echo "▸ Staging compose, migrations, scripts, env template…"
stage_files "$STAGE"

# A manifest the installer + auditor can check against (no surprise images).
{
  echo "version: $VERSION"
  echo "app_image: $APP_IMAGE"
  printf 'dep_images:\n'; for i in "${DEP_IMAGES[@]}"; do echo "  - $i"; done
} > "$STAGE/MANIFEST.txt"

TARBALL="$OUT/$NAME.tar.gz"
tar -C "$WORK" -czf "$TARBALL" "$NAME"
( cd "$OUT" && shasum -a 256 "$(basename "$TARBALL")" > "$(basename "$TARBALL").sha256" )

echo "✓ Bundle: $TARBALL"
echo "  $(cat "$TARBALL.sha256")"
echo "  Transfer the tarball + .sha256 to the isolated host and follow its README.md there."
