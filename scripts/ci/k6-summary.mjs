// SPDX-License-Identifier: Apache-2.0
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const routes = ['trust_evaluate', 'handshake_create'];

function percentile(samples, fraction) {
  if (!samples.length) return '—';
  const index = (samples.length - 1) * fraction;
  const lower = Math.floor(index);
  const a = samples[lower];
  const b = samples[Math.ceil(index)];
  return (a + (b - a) * (index - lower)).toFixed(2);
}

export function summary(dir) {
  const smoke = join(dir, 'k6-smoke-results.json');
  const staircase = join(dir, 'tests/k6/staircase-results.json');
  const lines = ['### k6 performance', ''];
  if (!existsSync(smoke)) {
    lines.push('No smoke results file. Check setup and the k6 log.');
  } else {
    // The small smoke artifact has one JSON record per line. Exclude warmup and setup.
    const groups = new Map(routes.map(route => [route, {
      http_req_duration: [], http_req_waiting: [], http_req_failed: [],
    }]));
    let unreadable = 0;
    for (const line of readFileSync(smoke, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      let point;
      try { point = JSON.parse(line); } catch { unreadable++; continue; }
      const { type, metric, data } = point ?? {};
      if (type !== 'Point' || data?.tags?.stage !== 'smoke') continue;
      const group = groups.get(data.tags.route);
      if (!group || !Object.hasOwn(group, metric)) continue;
      if (!Number.isFinite(data.value)) { unreadable++; continue; }
      group[metric].push(data.value);
    }
    lines.push('| Smoke route | Metric | Samples | p95 (ms) | p99 (ms) |',
      '| --- | --- | ---: | ---: | ---: |');
    for (const [route, group] of groups) {
      for (const [key, label] of [['http_req_waiting','Wait for first byte'], ['http_req_duration','Request duration']]) {
        const values = group[key].sort((a,b) => a-b);
        lines.push('| ' + [route, label, values.length, percentile(values, .95), percentile(values, .99)].join(' | ') + ' |');
      }
    }
    lines.push('');
    for (const [route, group] of groups) {
      const failures = group.http_req_failed;
      const ratio = failures.length ? failures.filter(Boolean).length + '/' + failures.length : 'no samples';
      lines.push('- ' + route + ' failed HTTP requests — ' + ratio);
    }
    if (unreadable) lines.push('', 'Incomplete smoke data. Unreadable records — ' + unreadable + '.');
  }
  // The staircase script writes its compact summary separately from the large raw stream.
  if (existsSync(staircase)) {
    let p95;
    try { p95 = JSON.parse(readFileSync(staircase, 'utf8')).slos?.handshake_create_p95_ms; } catch {}
    lines.push('', 'Staircase handshake p95 (informational) — ' + (Number.isFinite(p95) ? p95.toFixed(2) + ' ms' : 'unavailable'));
  }
  return lines.join('\n') + '\n';
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  process.stdout.write(summary(process.cwd()));
}
