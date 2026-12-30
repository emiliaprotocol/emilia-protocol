// SPDX-License-Identifier: Apache-2.0
//
// The files of the air-gapped install have to agree with each other and with the
// application. deploy/airgap/test-install.sh runs the install itself; this keeps
// the parts from drifting apart on every pull request.
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

import * as jose from 'jose';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import YAML from 'yaml';

import { getAgentRecordConfigurationReadiness } from '../lib/agent-record/readiness';
import { GUARD_ACTION_TYPES } from '../lib/guard-policies';

const root = new URL('../', import.meta.url);
const read = (path: string) => readFileSync(new URL(path, root), 'utf8');
const compose = YAML.parse(read('deploy/airgap/docker-compose.airgap.yml'));
const template = read('deploy/airgap/.env.airgap.example');
const install = read('deploy/airgap/install.sh');
const bundle = read('deploy/airgap/bundle.sh');
const readme = read('deploy/airgap/README.md');

/** What the key script prints, by name. */
function keys(args: string[] = [], secret = ''): Record<string, string> {
  return Object.fromEntries(
    execFileSync(process.execPath, ['scripts/airgap-keys.mjs', ...args], {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, SUPABASE_JWT_SECRET: secret },
      stdio: ['ignore', 'pipe', 'ignore'],
    })
      .trim()
      .split('\n')
      .map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
  );
}
const generated = keys();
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

  it('makes tokens that PostgREST accepts, and renews them alone', async () => {
    const secret = new TextEncoder().encode(generated.SUPABASE_JWT_SECRET);
    const renewed = keys(['--tokens'], generated.SUPABASE_JWT_SECRET);
    expect(Object.keys(renewed)).toEqual(['SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_ANON_KEY']);
    for (const made of [generated, renewed]) {
      for (const [name, role] of [['SUPABASE_SERVICE_ROLE_KEY', 'service_role'], ['SUPABASE_ANON_KEY', 'anon']]) {
        const { payload, protectedHeader } = await jose.jwtVerify(made[name], secret, { algorithms: ['HS256'] });
        expect(protectedHeader.alg).toBe('HS256');
        expect(payload).toMatchObject({ role, iss: 'supabase', exp: payload.iat! + 90 * 86_400 });
      }
    }
  });

  it('hands the app the address of the enclave, which the template and the README name', () => {
    const names = ['WEBAUTHN_ORIGIN', 'WEBAUTHN_RP_ID', 'EP_PUBLIC_BASE_URL', 'NEXT_PUBLIC_APP_URL'];
    for (const name of names) {
      const line = template.match(new RegExp(`^# (${name}=.+)$`, 'm'))![1];
      expect(readme, line).toContain(`\n${line}\n`);
      expect(compose.services.app.environment[name], name).toBe(`\${${name}:-}`);
    }
  });

  it('starts or names every scheduled job of the hosted service', () => {
    const lines = [...readme.matchAll(/^(\S+ \S+ \S+ \S+ \S+) +\. \$BUNDLE\/\.env\.airgap .*\$JOBS\/(\S+)$/gm)];
    const started = lines.map(([, schedule, job]) => ({ path: `/api/cron/${job}`, schedule }));
    const hosted: { path: string; schedule: string }[] = JSON.parse(read('vercel.json')).crons;
    expect(hosted).toEqual(expect.arrayContaining(started));
    expect(started.map((job) => job.path)).toContain('/api/cron/webhook-retry');
    for (const { path } of hosted) {
      if (!started.some((job) => job.path === path)) expect(readme, path).toContain(`\`${path}\``);
    }
  });

  it('knows the action types of the guard policy', () => {
    const listed = read('deploy/airgap/authority.sh').match(/^ACTIONS=\(([^)]*)\)/m)![1].trim().split(/\s+/);
    expect([...listed, GUARD_ACTION_TYPES.POLICY_ROLLOUT].sort()).toEqual(Object.values(GUARD_ACTION_TYPES).sort());
  });

  it('generates, asks for and checks the same secrets', () => {
    expect(Object.keys(generated).sort()).toEqual([...placeholders].sort());
    for (const name of placeholders) expect(readme, name).toMatch(new RegExp(`^\\|.*\`${name}\`.*\\|`, 'm'));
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

  it('never offers its secrets or its bundle to git', () => {
    const ignored = (path: string) => spawnSync('git', ['check-ignore', '--quiet', path], { cwd: root }).status === 0;
    for (const path of ['.env.airgap', 'deploy/airgap/.env.airgap', 'dist/ep-airgap-1.0.0.tar.gz', 'dist/ep-airgap-1.0.0.tar.gz.sha256']) {
      expect(ignored(path), path).toBe(true);
    }
    expect(ignored('deploy/airgap/.env.airgap.example')).toBe(false);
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

describe('the files of the bundle', () => {
  let staged: string;
  beforeAll(() => {
    staged = mkdtempSync(join(tmpdir(), 'ep-airgap-files-'));
    execFileSync('bash', ['deploy/airgap/bundle.sh', '--files-only', staged], { cwd: root });
  });
  afterEach(() => {
    for (const made of ['.env.airgap', 'images.tar', 'docker']) rmSync(join(staged, made), { force: true });
  });
  afterAll(() => rmSync(staged, { recursive: true, force: true }));

  it('contain everything the README tells a reader to run or open', () => {
    const page = readFileSync(join(staged, 'README.md'), 'utf8');
    const links = [...page.matchAll(/\]\(([^)#:]+)/g)].map((match) => match[1]);
    const commands = [...page.matchAll(/(?:^|[`\s(])(?:\.\/([a-z-]+\.sh)|node ((?:scripts|packages)\/\S+\.m?js))/gm)]
      .map((match) => match[1] ?? match[2]);
    expect(links.length).toBeGreaterThan(0);
    expect(commands).toEqual(expect.arrayContaining(['install.sh', 'authority.sh', 'scripts/airgap-keys.mjs', 'packages/verify/cli.js']));
    for (const file of new Set([...links, ...commands])) expect(existsSync(join(staged, file)), file).toBe(true);
  });

  /** .env.airgap as a text: the generated secrets, then these lines. */
  const environment = (lines: string[] = [], without: string[] = []) => [
    'POSTGRES_USER=ep', 'POSTGRES_DB=emilia',
    ...Object.entries(generated).filter(([name]) => !without.includes(name)).map(([name, value]) => `${name}=${value}`),
    ...lines,
  ].join('\n');

  /** install.sh with this .env.airgap. The stand-in for Docker stops it where it would load the images. */
  function installWith(text: string) {
    writeFileSync(join(staged, '.env.airgap'), `${text}\n`);
    writeFileSync(join(staged, 'images.tar'), '');
    writeFileSync(join(staged, 'docker'), '#!/bin/sh\n[ "$1 $2" = "compose version" ] || exit 42\n');
    chmodSync(join(staged, 'docker'), 0o755);
    const run = spawnSync('bash', [join(staged, 'install.sh')], {
      encoding: 'utf8', env: { PATH: `${staged}${delimiter}${process.env.PATH}` } as unknown as NodeJS.ProcessEnv,
    });
    return { accepted: run.status === 42, said: run.stdout };
  }

  it('install.sh refuses a secret that is set twice', () => {
    expect(installWith(environment())).toMatchObject({ accepted: true });
    for (const name of placeholders) {
      for (const again of [`${name}=${generated[name]}`, `export ${name}=another`]) {
        const run = installWith(environment([again]));
        expect(run.accepted, again).toBe(false);
        expect(run.said, again).toContain(`✗ ${name} is set twice in .env.airgap`);
      }
    }
    // A line behind a # sets nothing.
    expect(installWith(environment([`# EP_SECRET_KEY=${'0'.repeat(64)}`]))).toMatchObject({ accepted: true });
  });

  it('install.sh takes one https address for browsers, three times over', () => {
    const names = ['WEBAUTHN_ORIGIN', 'EP_PUBLIC_BASE_URL', 'NEXT_PUBLIC_APP_URL'];
    const lines = (changed: Record<string, string> = {}, address = 'https://ep.enclave.example') => [
      'WEBAUTHN_RP_ID=ep.enclave.example', ...names.map((name) => `${name}=${changed[name] ?? address}`),
    ];
    for (const good of [lines(), lines({}, 'https://ep.enclave.example:8443')]) {
      expect(installWith(environment(good)), good.join(' ')).toMatchObject({ accepted: true });
    }
    for (const name of names) {
      for (const wrong of ['http://ep.enclave.example', 'https://other.enclave.example', 'https://ep.enclave.example/']) {
        expect(installWith(environment(lines({ [name]: wrong }))), `${name}=${wrong}`).toMatchObject({ accepted: false });
      }
    }
    expect(installWith(environment(lines({}, 'http://ep.enclave.example')))).toMatchObject({ accepted: false });
  });

  it('install.sh asks for port 443 to be left out of the address', () => {
    const lines = (address: string) => [
      'WEBAUTHN_RP_ID=ep.enclave.example',
      ...['WEBAUTHN_ORIGIN', 'EP_PUBLIC_BASE_URL', 'NEXT_PUBLIC_APP_URL'].map((name) => `${name}=${address}`),
    ];
    const run = installWith(environment(lines('https://ep.enclave.example:443')));
    expect(run.accepted).toBe(false);
    expect(run.said).toContain("Leave ':443' out.");
    expect(installWith(environment(lines('https://ep.enclave.example:4430')))).toMatchObject({ accepted: true });
  });

  it('upgrade an older .env.airgap with the README command, which adds only what is missing', () => {
    const command = readFileSync(join(staged, 'README.md'), 'utf8')
      .match(/- \*\*Upgrade:\*\*[\s\S]*?```bash\n([\s\S]*?)```/)![1];
    const upgrade = () => execFileSync('bash', ['-c', command], { cwd: staged, stdio: 'ignore' });
    const file = () => readFileSync(join(staged, '.env.airgap'), 'utf8');
    const set = () => file().split('\n').filter((line) => /^[A-Z_]+=/.test(line));
    // As made before these two secrets existed, and without a newline at its end.
    const older = environment([], ['EP_SECRET_KEY', 'CRON_SECRET']);
    writeFileSync(join(staged, '.env.airgap'), older);
    upgrade();
    expect(set().slice(0, -2)).toEqual(older.split('\n'));
    expect(set().slice(-2).map((line) => line.split('=')[0])).toEqual(['EP_SECRET_KEY', 'CRON_SECRET']);
    expect(installWith(file().trimEnd())).toMatchObject({ accepted: true });
    const upgraded = set();
    upgrade();
    expect(set()).toEqual(upgraded);
  });

  it('refuse a mistake in who may do what before they touch the database', () => {
    const attempt = (...args: string[]) => spawnSync('bash', [join(staged, 'authority.sh'), ...args], { encoding: 'utf8' });
    const until = ['--until', '2999-12-31'];
    const actions = ['--actions', 'vendor_bank_account_change'];
    for (const [args, reason] of [
      [['agent'], /needs AGENT/],
      [['agent', 'pay ments', ...actions, ...until], /needs AGENT/],
      [['agent', 'payments-agent', ...until], /needs --actions/],
      [['agent', 'payments-agent', '--actions', 'vendor_bank_acount_change', ...until], /unknown action type/],
      [['agent', 'payments-agent', ...actions], /needs --until/],
      [['agent', 'payments-agent', ...actions, '--until', '2020-12-31'], /is over/],
      [['agent', 'payments-agent', ...actions, '--limit', '1e6', ...until], /--limit is a number/],
      [['approver', 'payments-agent', "jane'; --", ...actions, ...until], /needs AGENT PERSON/],
      [['approver', 'payments-agent', 'jane.chen', ...actions, ...until, '--limit', '5', '--currency', 'usd'], /--currency is a code/],
      [['admin-key', 'payments-agent'], /needs AGENT NAME/],
      // An empty value is what a script passes when its variable is not set.
      ...['--limit', '--from', '--until', '--currency', '--actions'].map(
        (option) => [['agent', 'payments-agent', ...actions, ...until, option, ''], new RegExp(`${option} needs a value`)] as const),
      [['agent', 'payments-agent', '--actions', 'ai_agent_payment_action beneficiary_creation', ...until], /without spaces/],
      [['agent', 'payments-agent', '--actions', 'vendor_bank_account_change, large_payment_release', ...until], /without spaces/],
      [['agent', 'payments-agent', '--actions', 'vendor_bank_account_change\nlarge_payment_release', ...until], /without spaces/],
      [['grant', 'payments-agent'], /unknown command/],
    ] as const) {
      const { status, stderr } = attempt(...args);
      expect(status, args.join(' ')).toBeGreaterThan(0);
      expect(stderr, args.join(' ')).toMatch(reason);
    }
    // Everything right: it looks for the install.
    expect(attempt('agent', 'payments-agent', ...actions, ...until).stderr).toMatch(/no \.env\.airgap here/);
    expect(attempt().stdout).toContain('vendor_bank_account_change');
  });
});
