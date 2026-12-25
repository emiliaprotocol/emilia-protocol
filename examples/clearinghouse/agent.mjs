#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// An AI agent places an order and puts it in the clearinghouse. Its key has a
// limit for each order.
//
//   node emilia-clearinghouse.mjs key northwind.example --agents --limit "5000 USD" --key northwind.example-key.json
//   (add the line it shows to your web domain)
//   EMILIA_KEY_PASSPHRASE=... node agent.mjs
//
// The agent gets placeOrder() as a tool. This program holds the key file and the
// passphrase. The model never sees either. The limit stands in the company's web
// domain, so an order over it does not clear, whatever the agent does. It does not
// limit how many orders there are, or where they go.
// Northwind (northwind.example) and Arden Parts are made up.
import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const TOOL = process.env.EMILIA_TOOL ?? fileURLToPath(new URL('./emilia-clearinghouse.mjs', import.meta.url));
const KEY = process.env.EMILIA_KEY_FILE ?? 'northwind.example-agent-key.json';

/** What you hand to the model as a tool. */
export const tool = {
  name: 'place_order',
  description: 'Sign a purchase order in the company\'s name and put it in the clearinghouse. Use only for an order that is really being placed.',
  input_schema: {
    type: 'object',
    properties: {
      number: { type: 'string', description: 'Order number, such as A-1001' },
      total: { type: 'string', description: 'Total with no sign or commas, such as 940.00' },
      currency: { type: 'string', description: 'Three letters, such as USD' },
      postcode: { type: 'string', description: 'Delivery ZIP or postal code' },
      supplier: { type: 'string', description: 'Who the order goes to' },
    },
    required: ['number', 'total', 'currency', 'postcode'],
  },
};

const cell = (value) => `"${String(value ?? '').replaceAll('"', '""')}"`;

/** Runs one tool call. `ok` is false when nothing was put in: tell the model why, and do not send the order. */
export async function placeOrder({ number, total, currency, postcode, supplier = '' }) {
  const folder = await mkdtemp(join(tmpdir(), 'order-'));
  try {
    const file = join(folder, 'order.csv');
    await writeFile(file, `PO number,Total,Currency,Ship to ZIP,Supplier\n${[number, total, currency, postcode, supplier].map(cell).join(',')}\n`);
    const { stdout } = await promisify(execFile)(process.execPath, [TOOL, 'put', file, '--key', KEY, '--agent', 'Buying agent', '--days', '30']);
    return { ok: true, message: stdout.trim() };
  } catch (error) {
    return { ok: false, message: String(error.stderr || error.stdout || error.message).trim() };
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

// Stands in for the model: in your program, call placeOrder() with the input of its tool call.
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const result = await placeOrder({ number: 'A-1001', total: '940.00', currency: 'USD', postcode: '02138', supplier: 'Arden Parts' });
  console.log(result.message);
  process.exitCode = result.ok ? 0 : 1;
}
