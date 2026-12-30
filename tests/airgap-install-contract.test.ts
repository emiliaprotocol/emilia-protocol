// SPDX-License-Identifier: Apache-2.0
//
// The files of the air-gapped install have to agree with each other and with the
// application. deploy/airgap/test-install.sh runs the install itself; this keeps
// the parts from drifting apart on every pull request.
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';
import YAML from 'yaml';

import { getAgentRecordConfigurationReadiness } from '../lib/agent-record/readiness';

const root = new URL('../', import.meta.url);
const read = (path: string) => readFileSync(new URL(path, root), 'utf8');
const compose = YAML.parse(read('deploy/airgap/docker-compose.airgap.yml'));
const template = read('deploy/airgap/.env.airgap.example');
const install = read('deploy/airgap/install.sh');
const bundle = read('deploy/airgap/bundle.sh');

const generated: Record<string, string> = Object.fromEntries(
  execFileSync(process.execPath, ['scripts/airgap-keys.mjs'], {
    cwd: root,
    encoding: 'utf8',
    env: { ...process.env, SUPABASE_JWT_SECRET: '' },
    stdio: ['ignore', 'pipe', 'ignore'],
  })
    .split('\n')
    .filter((line) => /^[A-Z]/.test(line))
    .map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
);
const placeholders = [...template.matchAll(/^([A-Z_]+)=CHANGE_ME/gm)].map((match) => match[1]);
const settings: Record<string, string> = {
  ...Object.fromEntries([...template.matchAll(/^([A-Z_]+)=(?!CHANGE_ME)(.*)$/gm)].map((m) => [m[1], m[2]])),
  ...generated,
};

/** What a container receives once compose has filled in .env.airgap. */
function environmentOf(service: string): Record<string, string> {
  return Object.fromEntries(Object.entries<string>(compose.services[service].environment).map(
    ([name, value]) => [name, value.replace(
      /\$\{([A-Z_]+)(?::([-?])([^}]*))?\}/g,
      (_match, variable, operator, fallback) => {
        const filled = settings[variable] ?? (operator === '-' ? fallback : undefined);
        if (filled === undefined) throw new Error(`${service} needs ${variable}, which nothing provides`);
        return filled;
      },
    )],
  ));
}

describe('the air-gapped install', () => {
  it('gives the app everything /api/health requires in production', () => {
    const readiness = getAgentRecordConfigurationReadiness(environmentOf('app'));

    expect(readiness).toMatchObject({ enforced: true, ready: true, unavailable: [] });
  });

  it('hands the app what replacing the commit signing key takes, as the template writes it', () => {
    const names = ['EP_COMMIT_SIGNING_KEY_ID', 'EP_COMMIT_SIGNING_KEYS'];
    // Unset, both arrive empty, which the app reads as "not configured".
    for (const name of names) expect(environmentOf('app')[name], name).toBe('');
    // install.sh reads the file with the shell, so the JSON has to survive that.
    const lines = names.map((name) => template.match(new RegExp(`^# (${name}=.*)$`, 'm'))![1]);
    const [label, keys] = names.map((name) => execFileSync(
      'bash',
      ['-c', `${lines.join('\n')}\nprintf %s "$${name}"`],
      { encoding: 'utf8' },
    ));
    expect(Object.keys(JSON.parse(keys))).toContain(label);
  });

  it('generates, asks for and checks the same secrets', () => {
    expect(Object.keys(generated).sort()).toEqual([...placeholders].sort());
    const checks = [...install.matchAll(/^require ([A-Z_]+) '(.+)'$/gm)];
    expect(checks.map((match) => match[1])).toEqual(expect.arrayContaining(placeholders));
    for (const [, name, pattern] of checks) expect(settings[name], name).toMatch(new RegExp(pattern));
    for (const name of placeholders) expect('').not.toMatch(new RegExp(checks.find((c) => c[1] === name)![2]));
  });

  it('keeps every container on the network without egress', () => {
    expect(compose.networks).toMatchObject({ epnet: { internal: true } });
    expect(Object.keys(compose.networks)).toEqual(['epnet']);
    for (const [name, service] of Object.entries<any>(compose.services)) {
      const networks = Array.isArray(service.networks) ? service.networks : Object.keys(service.networks);
      expect(networks, name).toEqual(['epnet']);
      expect(service.network_mode, name).toBeUndefined();
      // Docker ignores published ports on an internal network without a word.
      expect(service.ports, name).toBeUndefined();
    }
  });

  it('restarts on liveness and verifies readiness', () => {
    expect(compose.services.app.healthcheck.test.join(' ')).toContain('/api/live');
    expect(read('deploy/airgap/verify.sh')).toContain('$APP/api/health');
  });

  it('does not run anonymous database requests as the superuser', () => {
    const rest = environmentOf('rest');
    expect(rest.PGRST_DB_ANON_ROLE).toBe('anon');
    expect(new URL(rest.PGRST_DB_URI).username).toBe('authenticator');
    expect(rest.PGRST_DB_URI).not.toContain(generated.POSTGRES_PASSWORD);
  });

  it('ships every image and file it uses', () => {
    for (const { image } of Object.values<any>(compose.services)) expect(bundle).toContain(`"${image}"`);
    for (const [, file] of install.matchAll(/< (sql\/[a-z-]+\.sql)/g)) {
      const source = file === 'sql/roles.sql' ? 'supabase/roles.sql' : `deploy/airgap/${file}`;
      expect(existsSync(new URL(source, root)), source).toBe(true);
    }
    for (const line of read('deploy/airgap/skip-migrations.txt').split('\n')) {
      if (line && !line.startsWith('#')) {
        expect(existsSync(new URL(`supabase/migrations/${line}`, root)), line).toBe(true);
      }
    }
  });
});
