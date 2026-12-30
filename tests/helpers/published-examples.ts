// SPDX-License-Identifier: Apache-2.0
// Runs an example exactly as a document or a page publishes it. A test hands in stand-ins
// for the services and values that the example names. Nothing else is replaced, so an
// example that no reader could finish fails here.
//
// Nothing here is used outside tests.

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

export const ROOT = resolve(import.meta.dirname, '../..');
export const read = (path: string): string => readFileSync(resolve(ROOT, path), 'utf8');

/** The first fenced js block of a document that has all of these words. */
export function block(path: string, ...words: string[]): string {
  const found = [...read(path).matchAll(/```js\n([\s\S]*?)```/g)].map(([, code]) => code)
    .find((code) => words.every((word) => code.includes(word)));
  if (!found) throw new Error(`${path} has no js example with ${words.join(' and ')}`);
  return found;
}

/** The text of a snippet constant of a page. */
export function snippet(path: string, name: string): string {
  const literal = read(path).match(new RegExp(`^const ${name} = (\`[\\s\\S]*?[^\\\\]\`);$`, 'm'))?.[1];
  if (!literal) throw new Error(`${path} has no snippet ${name}`);
  return new Function(`return ${literal};`)();
}

const AsyncFunction = (async () => {}).constructor as any;

/**
 * Run an example. `modules` are the packages it imports, `standIns` the services and
 * values it names, `keep` the variables to hand back.
 */
export async function runExample(
  code: string,
  modules: Record<string, unknown>,
  standIns: Record<string, unknown>,
  keep: string[] = [],
): Promise<any> {
  const body = code.replace(/^import \{([^}]*)\} from '([^']+)';$/gm, (_line, names, from) => {
    if (!modules[from]) throw new Error(`the example imports ${from}`);
    return `const {${names}} = modules['${from}'];`;
  });
  return new AsyncFunction('modules', ...Object.keys(standIns), `${body}\nreturn { ${keep.join(', ')} };`)(
    modules, ...Object.values(standIns),
  );
}
