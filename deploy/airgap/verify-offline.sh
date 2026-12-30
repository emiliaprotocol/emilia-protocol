#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# verify-offline.sh — prove EP's verification works with ZERO network.
#
# This is the core air-gap property and it is testable anywhere, no Docker
# needed: EP receipts, Merkle anchors, and Class-A signoffs verify with pure
# crypto and no I/O. Runs the JS reference verifier over the canonical vectors
# and the @emilia-protocol/verify suite.
#
# Works both from a checked-out repo and from inside an unpacked bundle, which
# keeps these files at the same relative paths.

set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$HERE"
[ -d "$ROOT/packages/verify" ] || ROOT="$(cd "$HERE/../.." && pwd)"

fail=0
echo "▸ Offline conformance vectors (JS reference verifier)…"
# The runner prints what it finds for each vector. Every one has to be as expected.
VECTORS="$ROOT/conformance/vectors/receipts.v1.json"
if out="$( { node "$ROOT/conformance/runners/run-js.mjs" "$VECTORS" | node -e '
  const fs = require("node:fs");
  const { vectors } = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  const found = new Map(JSON.parse(fs.readFileSync(0, "utf8")).map((row) => [row.id, row.valid]));
  const wrong = vectors.filter((vector) => found.get(vector.id) !== vector.expect.valid);
  for (const { id } of wrong) console.log("not as expected: " + id);
  if (vectors.length === 0 || wrong.length > 0) process.exit(1);
  console.log(vectors.length);' "$VECTORS"; } 2>&1 )"; then
  echo "  ✓ ${out##*$'\n'} canonical receipt vectors verify, or are refused, as they should be, with no network"
else
  echo "  ✗ conformance verifier failed:"; tail -20 <<<"$out"; fail=1
fi

echo "▸ @emilia-protocol/verify suite (pure Node crypto)…"
if out="$(node --test "$ROOT/packages/verify/test.js" 2>&1)"; then
  echo "  ✓ verify suite passes with no network"
else
  echo "  ✗ verify suite failed:"; tail -20 <<<"$out"; fail=1
fi

echo
if [ "$fail" -eq 0 ]; then
  echo "✓ Offline verification PASSED — receipts verify with zero network access."
else
  echo "✗ Offline verification FAILED"
fi
exit "$fail"
