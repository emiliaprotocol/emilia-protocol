// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

// `expo install --check` and Expo Doctor ignore a wrong version of any package
// named in this list, so an entry would hide a mismatch from CI.
test('expo.install.exclude stays empty so Expo checks every package', () => {
  const packageJson = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.deepEqual(packageJson.expo?.install?.exclude, []);
});
