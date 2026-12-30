// SPDX-License-Identifier: Apache-2.0
//
// Reads docs/guides/QUICK_START_INTEGRATION.md the way its readers use it: the
// commands in order, each with the answers that the guide shows for it.
import { readFileSync } from 'node:fs';

const GUIDE = new URL('../../docs/guides/QUICK_START_INTEGRATION.md', import.meta.url);

/** [{ step, command, answers: [{ label, status, body }] }], the setup first. */
export function readGuide(text = readFileSync(GUIDE, 'utf8')) {
  const parts = [];
  let step = 'Setup';
  let label = '';
  let fence = null;
  for (const line of text.split('\n')) {
    if (fence) {
      if (line !== '```') { fence.lines.push(line); continue; }
      const content = fence.lines.join('\n');
      if (fence.language === 'bash') parts.push({ step, command: content, answers: [] });
      if (fence.language === 'json') {
        const status = Number(/\((\d{3})\b/.exec(label)?.[1]);
        if (!status) throw new Error(`an answer in "${step}" has no "**Response (<status>)**" above it`);
        parts.at(-1).answers.push({ label, status, body: JSON.parse(content) });
      }
      fence = null;
    } else if (line.startsWith('```')) {
      fence = { language: line.slice(3), lines: [] };
    } else if (line.startsWith('## ')) {
      step = line.slice(3);
    } else if (line.startsWith('**Response')) {
      label = line;
    }
  }
  return parts;
}

// Values that differ each time. The guide shows an example of the same kind.
const KINDS = [
  /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/,
  /^[0-9a-f]{64}$/,
  /^(epc|ep_rcpt|ep_dlg|ep_disp)_[0-9a-f]{32}$/,
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|\+00:00)$/,
];

export const isExample = (value) => KINDS.some((pattern) => pattern.test(value));

/**
 * What an answer lacks of the one in the guide, or has differently. `names` maps
 * the guide's placeholders to real values. The guide may leave out members, and
 * may show only the first objects of a list.
 */
export function differences(shown, actual, names = {}, path = 'answer') {
  if (Array.isArray(shown)) {
    if (!Array.isArray(actual)) return [`${path}: expected a list, got ${JSON.stringify(actual)}`];
    const objects = typeof shown[0] === 'object';
    if (objects ? actual.length < shown.length : actual.length !== shown.length) {
      return [`${path}: expected ${JSON.stringify(shown)}, got ${JSON.stringify(actual)}`];
    }
    return shown.flatMap((item, index) => differences(item, actual[index], names, `${path}[${index}]`));
  }
  if (shown && typeof shown === 'object') {
    if (!actual || typeof actual !== 'object') return [`${path}: expected an object, got ${JSON.stringify(actual)}`];
    return Object.entries(shown).flatMap(([key, value]) => (key in actual
      ? differences(value, actual[key], names, `${path}.${key}`)
      : [`${path}.${key}: missing`]));
  }
  const expected = names[shown] ?? shown;
  const kind = shown in names ? undefined : KINDS.find((pattern) => pattern.test(shown));
  return (kind ? kind.test(actual) : actual === expected)
    ? []
    : [`${path}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`];
}
