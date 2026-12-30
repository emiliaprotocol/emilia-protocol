// SPDX-License-Identifier: Apache-2.0
//
// Runs every command of the quick start guide, in order and in one shell, as two
// new accounts, and compares each answer with the one that the guide shows.
// See service.mjs for how to run it.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { differences, readGuide } from './guide.mjs';
import { BASE, check, finish, giveEvidence, register, registerIssuer, request } from './service.mjs';

const [setup, ...parts] = readGuide();
const agent = await register('agent');
const counterparty = await register('counterparty');
const names = { 'your-agent-entity-id': agent.id, 'counterparty-entity-id': counterparty.id };

const directory = mkdtempSync(join(tmpdir(), 'ep-quick-start-'));
process.on('exit', () => rmSync(directory, { recursive: true, force: true }));

/** Runs the commands in one shell and returns the status and body each one got. */
function run(commands) {
  const script = [
    'set -euo pipefail',
    // The same curl, which also notes the status of its last answer.
    'curl() { command curl -D headers "$@"; }',
    setup.command,
    // The two accounts reach the shell as variables, never as text of the script.
    'export EP_BASE="$TEST_EP_BASE" EP_KEY="$TEST_EP_KEY" EP_ENTITY="$TEST_EP_ENTITY"',
    'export COUNTERPARTY_KEY="$TEST_COUNTERPARTY_KEY" COUNTERPARTY="$TEST_COUNTERPARTY"',
    ...commands.map((command, index) => `: > headers\n{\n${command}\n} > ${index}.body\ncp headers ${index}.headers`),
  ].join('\n');
  const { status, stderr } = spawnSync('bash', ['-c', script], {
    cwd: directory,
    encoding: 'utf8',
    env: {
      ...process.env,
      no_proxy: '*',
      TEST_EP_BASE: BASE,
      TEST_EP_KEY: agent.key,
      TEST_EP_ENTITY: agent.id,
      TEST_COUNTERPARTY_KEY: counterparty.key,
      TEST_COUNTERPARTY: counterparty.id,
    },
  });
  if (status !== 0) throw new Error(`a command failed: ${stderr}`);
  return commands.map((_, index) => {
    const headers = readFileSync(join(directory, `${index}.headers`), 'utf8');
    const body = readFileSync(join(directory, `${index}.body`), 'utf8');
    return { status: Number(/^HTTP\/\S+ (\d+)/m.exec(headers)?.[1]), body: body && JSON.parse(body) };
  });
}

function compare(part, answer, shown) {
  const problems = [
    ...(answer.status === shown.status ? [] : [`status: expected ${shown.status}, got ${answer.status}`]),
    ...differences(shown.body, answer.body, names),
  ];
  console.log(`\n${part.step}\n    ${answer.status} ${JSON.stringify(answer.body)}`);
  check(shown.label.replaceAll('*', ''), problems.length === 0, problems.join('\n      '));
}

console.log('The quick start, as two new accounts');
const answers = run(parts.map((part) => part.command));
parts.forEach((part, index) => {
  if (part.answers.length) compare(part, answers[index], part.answers[0]);
});
check('the guide counts the policies right', answers[0].body.policies.length === 8, answers[0].body.policies.length);

console.log('\nThe other answer of Step 5: an issuer vouches for both sides, and there is evidence');
const isPresentation = (part) => part.command.includes('/present"');
const start = parts.findIndex((part) => part.step.startsWith('Step 2'));
const [handshake] = run(parts.slice(start, parts.findIndex(isPresentation)).map((part) => part.command))
  .map((answer) => answer.body).filter(Boolean);
const issuer = registerIssuer();
for (const part of parts.filter(isPresentation)) {
  const { party_role: role, claims } = JSON.parse(/-d '(\{[\s\S]*\})'/.exec(part.command)[1]);
  const entity = role === 'initiator' ? agent : counterparty;
  const { status, body } = await request(`/api/handshake/${handshake.handshake_id}/present`, entity.key,
    issuer.presentation(handshake.handshake_id, role, entity, claims));
  check(`the ${role}'s claims are verified`, status === 201 && body.verified === true, JSON.stringify(body));
}
const withoutHandshake = { entity_id: agent.id, action: 'transact', policy: 'standard' };
giveEvidence(agent, 7);
const seven = await request('/api/trust/gate', agent.key, withoutHandshake);
check('receipts from seven others are not enough evidence',
  seven.body.reasons.join() === 'Insufficient evidence: 14.0 (required: 15)', JSON.stringify(seven.body));
giveEvidence(agent, 1);
const eight = await request('/api/trust/gate', agent.key, withoutHandshake);
check('from eight they are, and then the gate allows without a handshake too',
  eight.body.decision === 'allow', JSON.stringify(eight.body));
const last = parts.at(-1);
const [, verdict, permission] = run([
  'export HS_ID=$(jq -r .handshake_id handshake.json)',
  parts.find((part) => part.command.includes('/verify"')).command,
  last.command,
]);
check('the verdict is accepted, without reasons',
  verdict.body.outcome === 'accepted' && verdict.body.reason_codes.length === 0, JSON.stringify(verdict.body));
compare(last, permission, last.answers[1]);
finish();
