// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export default function setup(project) {
  if (!project.config.coverage.enabled || process.env.INTEGRATION_POSTGRES === '1') return;
  const bin = process.env.EP_COVERAGE_PG_BIN || (process.env.GITHUB_ACTIONS === 'true' && process.platform === 'linux'
    ? execFileSync('pg_config', ['--bindir'], { encoding: 'utf8' }).trim() : '');
  if (!bin) return;
  const socket = mkdtempSync(join(tmpdir(), 'ep-cov-'));
  const data = join(socket, 'data');
  const ctl = (...args) => execFileSync(join(bin, 'pg_ctl'), ['-D', data, ...args]);
  execFileSync(join(bin, 'initdb'), ['-D', data, '-U', 'ep_test', '-A', 'trust', '--no-locale', '-E', 'UTF8']);
  ctl('-l', join(socket, 'server.log'), '-o', "-h '' -p 54829 -k '" + socket.replaceAll("'", "'\\''") + "'", 'start');
  project.provide('orderTestSocket', socket);
  return () => {
    ctl('-m', 'fast', 'stop');
    rmSync(socket, { recursive: true, force: true });
  };
}
