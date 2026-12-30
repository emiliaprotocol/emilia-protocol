// SPDX-License-Identifier: Apache-2.0
//
// public/quickstart.html repeats docs/guides/QUICK_START_INTEGRATION.md on the
// website. CI runs the guide's commands against a real service
// (tests/running-service/quick-start.mjs). This keeps the page on the same ones.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { readGuide } from './running-service/guide.mjs';

const guide = readGuide();
const page = readFileSync(new URL('../public/quickstart.html', import.meta.url), 'utf8');

/** The text between the tags. Repeated, so that what is left never forms a tag. */
function withoutTags(html: string): string {
  let before: string;
  do {
    before = html;
    html = html.replace(/<[^>]+>/g, '');
  } while (html !== before);
  return html;
}

/** What public/quickstart.js copies: the text, without the prompts. */
const text = (html: string) => withoutTags(html.replaceAll('<span class="bash-$">$ </span>', ''))
  .replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&');
const blocks = [...page.matchAll(/<div class="code-block">([\s\S]*?)<pre>([\s\S]*?)<\/pre>/g)]
  .map(([, header, code]) => ({ copied: header.includes('code-copy'), text: text(code) }));

describe('the quick start', () => {
  it('has a command for each of its five steps, and a shell can read them all', () => {
    const steps = new Set(guide.map(({ step }) => /^Step \d/.exec(step)?.[0]).filter(Boolean));
    expect([...steps]).toEqual(['Step 1', 'Step 2', 'Step 3', 'Step 4', 'Step 5']);
    for (const { command } of guide) execFileSync('bash', ['-n'], { input: command });
  });

  it('has the same commands on the page as in the guide', () => {
    const commands = blocks.filter(({ copied }) => copied).map((block) => block.text);
    // After the guide's commands, the page installs the SDKs.
    expect(commands.pop()).toContain('npm install @emilia-protocol/sdk');
    expect(commands).toEqual(guide.map(({ command }) => command));
  });

  it('has the same answers on the page as in the guide', () => {
    const [policies, ...answers] = guide.flatMap((part) => part.answers.map(({ body }) => body));
    const shown = blocks.filter((block) => block.text.startsWith('{')).map((block) => JSON.parse(block.text));
    expect(shown).toEqual(answers);
    // The page shows the policies of Step 1 as cards.
    for (const { name, min_score, min_confidence } of policies.policies) {
      const card = page.split('<div class="policy-card">').find((part) => part.includes(`>${name}</div>`));
      expect(card).toContain(`<code>min_score: ${min_score}</code>, <code>min_confidence: ${min_confidence}</code>`);
    }
  });

  it('has no script that the Content-Security-Policy of the site refuses', () => {
    expect(page).not.toMatch(/<script(?![^>]*\ssrc=)/);
    expect(page).not.toMatch(/<[^>]+\son\w+=/);
  });
});
