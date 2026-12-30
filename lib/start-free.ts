// SPDX-License-Identifier: Apache-2.0
/**
 * What /signup sends, and what it gets back.
 *
 * The page hands out a pilot key: it watches and reports, and it can approve or
 * stop nothing. Registering an entity (POST /api/entities/register) is closed in
 * production unless the operator opens it, so this page must not depend on it.
 */

export const START_FREE_PATH = '/api/pilot/sandbox/provision';

/** What a visitor can try first. The value selects the example that comes back. */
export const FIRST_ACTIONS: ReadonlyArray<readonly [value: string, label: string]> = [
  ['fin', 'An $82,000 payment'],
  ['gov', 'A supplier’s new bank account'],
  ['health', 'A person overriding a case decision'],
];

export interface StartFreeForm {
  name: string;
  first: string;
}

export const startFreeBody = ({ name, first }: StartFreeForm) => ({ name: name.trim(), vertical: first });

export interface StartFreeResult {
  api_key: string;
  organization_id: string;
  try_now: { curl: string; report_curl: string };
}
