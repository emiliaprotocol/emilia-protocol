// SPDX-License-Identifier: Apache-2.0
// The upstream Vitest runner, with one added refusal: a mutant that has
// covering tests and runs none of them is an error, not a survivor. A test
// name filter that stops matching Vitest's names does exactly that, silently.
// Stryker 9.6.1 had such a filter for Vitest 5; 10.x matches the names itself,
// so this adapter no longer rewrites the filter.
import { declareFactoryPlugin, PluginKind } from '@stryker-mutator/api/plugin';
import {
  strykerPlugins as upstreamPlugins,
  strykerValidationSchema,
} from '@stryker-mutator/vitest-runner';

// Stryker's published plugin type includes factory variants without `.inject`;
// the installed Vitest runner factory is checked at runtime below.
const upstreamFactory = /** @type {any} */ (upstreamPlugins.find(
  (plugin) => plugin.kind === PluginKind.TestRunner && plugin.name === 'vitest',
)?.factory);

if (typeof upstreamFactory !== 'function' || !Array.isArray(upstreamFactory.inject)) {
  throw new Error('Stryker Vitest runner factory or inject tokens are unavailable');
}

export function refuseEmptyMutantRuns(runner) {
  const mutantRun = runner.mutantRun.bind(runner);

  runner.mutantRun = async (options) => {
    const result = await mutantRun(options);
    if (options.testFilter?.some((id) => id.includes('#')) && result.nrOfTests === 0) {
      throw new Error('Covered mutant executed zero Vitest tests');
    }
    return result;
  };

  return runner;
}

function createVitest5Runner(injector) {
  return refuseEmptyMutantRuns(upstreamFactory(injector));
}
createVitest5Runner.inject = upstreamFactory.inject;

export const strykerPlugins = [
  declareFactoryPlugin(PluginKind.TestRunner, 'vitest-5', createVitest5Runner),
];
export { strykerValidationSchema };
