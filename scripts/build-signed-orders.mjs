#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Makes the two files that have to work without this repository or service:
// examples/signed-orders/commitment.mjs, one file with no dependencies, and
// public/check-signed-order.html, a page that people keep on their own computer.
// Run with --check to see whether they are up to date.
import { readFileSync, writeFileSync } from 'node:fs';
import { build } from 'esbuild';

const root = new URL('../', import.meta.url);
const file = (path) => new URL(path, root);
async function bundle(contents) {
  const { outputFiles } = await build({
    stdin: { contents, resolveDir: root.pathname, loader: 'ts' }, bundle: true, write: false, format: 'esm', platform: 'neutral', target: 'es2022', charset: 'utf8', legalComments: 'none',
    plugins: [{ name: 'ts-behind-js', setup: ({ onResolve }) => onResolve({ filter: /^\..*\.js$/ }, ({ path, resolveDir }) => ({ path: `${resolveDir}/${path.replace(/\.js$/, '.ts')}` })) }],
  });
  return outputFiles[0].text;
}
const library = `// @ts-nocheck — runnable example, plain JavaScript.
// SPDX-License-Identifier: Apache-2.0
// Made from lib/exchange/commitment.ts by scripts/build-signed-orders.mjs. Do not edit.
/* eslint-disable */
${await bundle("export * from './lib/exchange/commitment.ts'; export { amounts, typedMoney, within } from './lib/exchange/details.ts'; export { normalizeDomain, recordHost } from './lib/standing/domain-name.ts'; export { openKey, sealKey } from './lib/exchange/key-file.ts';")}`;
const program = await bundle("import './lib/exchange/check-page.ts';");
const page = readFileSync(file('lib/exchange/check-page.html'), 'utf8').replace('// PROGRAM', () => program.replaceAll('</script', '<\\/script'));
const made = { 'examples/signed-orders/commitment.mjs': library, 'public/check-signed-order.html': page };

let stale = false;
for (const [path, text] of Object.entries(made)) {
  if (!process.argv.includes('--check')) writeFileSync(file(path), text);
  else if (readFileSync(file(path), 'utf8') !== text) { stale = true; console.error(`${path} is out of date. Run: node scripts/build-signed-orders.mjs`); }
}
process.exit(stale ? 1 : 0);
