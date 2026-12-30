// SPDX-License-Identifier: Apache-2.0
//
// Every command of lib/protocol-write.ts must be able to leave its event. The
// list of aggregate types is in the code and in a database constraint, and this
// test keeps the two together.
import { randomUUID } from 'node:crypto';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { COMMAND_TYPES, _internals } from '../lib/protocol-write';
import { createMigratedDatabase, migration, type MigratedDatabase } from './helpers/migrated-database';

const { COMMAND_TO_AGGREGATE, buildProtocolEvent } = _internals;
const COMMANDS = Object.values(COMMAND_TYPES) as string[];

const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
let database: MigratedDatabase;

/** Stores an event like protocolWrite does, as the application's role. */
async function store(commandType: string, aggregateType: string): Promise<void> {
  const event = buildProtocolEvent({
    aggregateType,
    aggregateId: 'test',
    commandType,
    payload: { test: true },
    actorAuthorityId: 'test',
    idempotencyKey: randomUUID(),
  });
  const columns = Object.keys(event);
  await database.client.query('SET ROLE service_role');
  try {
    await database.client.query(
      `INSERT INTO protocol_events (${columns.join(', ')})
       VALUES (${columns.map((_column, index) => `$${index + 1}`).join(', ')})`,
      Object.values(event),
    );
  } finally {
    await database.client.query('RESET ROLE');
  }
}

async function refusedCommands(): Promise<string[]> {
  const refused: string[] = [];
  for (const command of COMMANDS) {
    try {
      await store(command, COMMAND_TO_AGGREGATE[command]);
    } catch (error) {
      expect(error).toMatchObject({ code: '23514', constraint: 'protocol_events_aggregate_type_check' });
      refused.push(command);
    }
  }
  return refused;
}

suite('protocol events', () => {
  beforeAll(async () => {
    database = await createMigratedDatabase('20261230100000');
  });

  afterAll(() => database?.drop());

  it('are stored for every command', async () => {
    expect(await refusedCommands()).toEqual([
      COMMAND_TYPES.EXPIRE_CONTINUITY_CLAIMS,
      COMMAND_TYPES.EYE_RECORD_OBSERVATION,
      COMMAND_TYPES.EYE_ISSUE_ADVISORY,
      COMMAND_TYPES.EYE_CREATE_SUPPRESSION,
      COMMAND_TYPES.EYE_REVOKE_SUPPRESSION,
    ]);

    await database.client.query(migration('20261230100000'));

    expect(await refusedCommands()).toEqual([]);
  });

  it('are refused for a type that no command has', async () => {
    await expect(store('test', 'unknown')).rejects.toMatchObject({ code: '23514' });
  });
});
