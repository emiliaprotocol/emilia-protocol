// SPDX-License-Identifier: Apache-2.0
// A Claude Code hook that cannot start (Node.js missing, file missing, crash) does
// not stop anything unless its entry says `"onFailure": "block"`. Every hook file
// and example we ship that is meant to stop a call has to say it.
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const root = process.cwd();
const read = (file: string) => fs.readFileSync(path.join(root, file), 'utf8');

/** Files where a reader finds a hook to copy or install. */
function shippedFiles(directory: string): string[] {
  return fs.readdirSync(path.join(root, directory), { withFileTypes: true }).flatMap((entry) => {
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) return ['node_modules', 'dist'].includes(entry.name) ? [] : shippedFiles(file);
    return /\.(json|md|mdx)$/.test(entry.name) ? [file] : [];
  });
}

/** Every hook that runs before a tool, from a JSON file or from the JSON blocks of a document. */
function preToolHooks(file: string): Array<Record<string, unknown>> {
  const text = read(file);
  if (!text.includes('"PreToolUse"')) return [];
  const sources = file.endsWith('.json')
    ? [text]
    : [...text.matchAll(/```json\n([\s\S]*?)```/g)].map((match) => match[1]);
  return sources.filter((source) => source.includes('"PreToolUse"')).flatMap((source) => {
    const settings = JSON.parse(source);
    // Muse Code has a hook format of its own, without this setting. Its hook is an
    // early courtesy; the MCP gate behind it is what refuses the call.
    if (Object.hasOwn(settings, 'schema_version')) return [];
    return (settings.hooks?.PreToolUse ?? []).flatMap((matcher: any) => matcher.hooks);
  });
}

const FILES = ['docs', 'examples', 'integrations'].flatMap(shippedFiles)
  .map((file) => ({ file, hooks: preToolHooks(file) }))
  .filter(({ hooks }) => hooks.length > 0);

describe('hooks that are meant to stop a tool call', () => {
  it('finds the hook files and examples we ship', () => {
    expect(FILES.map(({ file }) => file).sort()).toEqual([
      'docs/AGENT-GATE.md',
      'examples/claude-code/settings.snippet.json',
      'integrations/claude-code-plugin/hooks/hooks.json',
    ]);
  });

  it.each(FILES)('REGRESSION: $file blocks the call when its check cannot run', ({ hooks }) => {
    for (const hook of hooks) {
      expect(hook.type).toBe('command');
      expect(hook.onFailure).toBe('block');
    }
  });

  it('names scripts that exist, from the root of the project or plugin', () => {
    const roots: Record<string, string> = {
      $CLAUDE_PROJECT_DIR: '.', '${CLAUDE_PROJECT_DIR}': '.', '${CLAUDE_PLUGIN_ROOT}': 'integrations/claude-code-plugin',
    };
    for (const { file, hooks } of FILES) {
      for (const hook of hooks) {
        const [, base, script] = String(hook.command).match(/"(\$CLAUDE_PROJECT_DIR|\$\{CLAUDE_PROJECT_DIR\}|\$\{CLAUDE_PLUGIN_ROOT\})\/([^"]+)"/) ?? [];
        expect(base, `${file}: ${hook.command}`).toBeDefined();
        expect(fs.existsSync(path.join(root, roots[base], script)), `${file}: ${script}`).toBe(true);
      }
    }
  });

  it('REGRESSION: the Claude Agent SDK examples block when the hook crashes or hangs', () => {
    for (const file of ['integrations/claude-agent-sdk/README.md', 'integrations/claude-agent-sdk/guard_hook.py']) {
      const registrations = read(file).match(/HookMatcher\([\s\S]*?\)\]/g) ?? [];
      expect(registrations.length, file).toBeGreaterThan(0);
      for (const registration of registrations) {
        expect(registration, file).toContain('on_failure="block"');
        // The SDK gives a hook 60 seconds; this one waits up to 590 for a person.
        expect(Number(registration.match(/timeout=(\d+)/)?.[1]), file).toBeGreaterThan(590);
      }
    }
  });
});
