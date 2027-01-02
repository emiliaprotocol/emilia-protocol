// Cross-check of EP-RECEIPT-v1 vectors with AMEP's independently written checker.
// The checker (checkReceipt from AMEP's EP profile) is vendored as ep.mjs beside this file, pinned by
// commit and SHA-256 (SOURCE.md), and passed here by path. It was written from the vectors and EP's verifier README, not EP's code.
// Usage: node conformance/amep-crosscheck/run.mjs <path-to-ep.mjs>
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const checkerPath = process.argv[2];
if (!checkerPath) { console.error("usage: run.mjs <path-to-ep.mjs>"); process.exit(2); }
const { checkReceipt } = await import(pathToFileURL(resolve(checkerPath)).href);

const vectors = JSON.parse(readFileSync("conformance/vectors/receipts.v1.json", "utf8")).vectors;
let differ = 0;
for (const v of vectors) {
  const got = checkReceipt(v.document, v.public_key);
  const expected = v.expect?.valid;
  if (got.valid !== expected) {
    differ++;
    console.log(`DIFFERS ${v.id}: expected valid=${expected}, AMEP's checker says valid=${got.valid}${got.problems.length ? ` (${got.problems.join("; ")})` : ""}`);
  }
}
console.log(`${vectors.length - differ} of ${vectors.length} receipts.v1 cases agree with AMEP's checker`);
process.exit(differ ? 1 : 0);
