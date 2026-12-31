// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { refuseEmptyMutantRuns } from './stryker-vitest5-runner.mjs';

test('refuses to silently survive when a covered mutant runs zero tests', async () => {
  const runner = refuseEmptyMutantRuns({
    async mutantRun() {
      return { status: 'survived', nrOfTests: 0 };
    },
  });

  await assert.rejects(
    runner.mutantRun({ testFilter: ['tests/example.test.ts#covered > test'] }),
    /Covered mutant executed zero Vitest tests/,
  );
});

test('passes on the result of a run that executed tests or filtered none', async () => {
  let result = { status: 'killed', nrOfTests: 1 };
  const runner = refuseEmptyMutantRuns({ async mutantRun() { return result; } });

  assert.equal(await runner.mutantRun({ testFilter: ['tests/example.test.ts#covered > test'] }), result);
  result = { status: 'survived', nrOfTests: 0 };
  assert.equal(await runner.mutantRun({}), result);
});
