// SPDX-License-Identifier: Apache-2.0
//
// The part of the database's REST interface that the application uses, answered
// by a real PostgreSQL. The real supabase-js client sends its requests here. So
// a filter arrives as the text in its URL, and comparing two ids of different
// types fails the way it fails in production.
import pg from 'pg';

const COMPARISONS: Record<string, string> = { eq: '=', neq: '<>', gt: '>', gte: '>=', lt: '<', lte: '<=', cs: '@>' };
const NOT_FILTERS = new Set(['select', 'order', 'limit', 'columns', 'on_conflict']);

/**
 * A fetch() that answers `/rest/v1/...` from the database behind `client`. With
 * a pool, requests can meet inside the database. `onRefusal` hears of every request that the database refuses, also when the
 * application ignores the error.
 */
export function databaseApi(client: Pick<pg.Client, 'query'>, onRefusal?: (refusal: string) => void): typeof fetch {
  const id = pg.escapeIdentifier;
  /** A column of the table. `after_state->>signoff_id` reads a member of a JSON column. */
  const column = (name: string): string => name.split(/(->>?)/)
    .reduce((sql, part, i) => sql + (i === 0 ? `t.${id(part)}` : i % 2 ? part : pg.escapeLiteral(part)), '');
  const rowsOf = async (sql: string, values: unknown[] = []): Promise<any[]> => (await client.query(sql, values)).rows;

  /** `a,b,alias:table!foreign_key(c)`: columns, and columns of a referenced row. */
  async function columns(select: string): Promise<string> {
    const parts = select.replaceAll(/\s/g, '').match(/[^,(]+(\([^)]*\))?/g) ?? ['*'];
    return (await Promise.all(parts.map(async (part) => {
      const [, alias, table, key, inner] = /^(\w+):(\w+)!(\w+)\((.*)\)$/.exec(part) ?? [];
      if (!inner) return part === '*' ? 't.*' : `t.${id(part)}`;
      const [fk] = await rowsOf(`
        SELECT here.attname AS here, there.attname AS there FROM pg_catalog.pg_constraint
          JOIN pg_catalog.pg_attribute here ON here.attrelid = conrelid AND here.attnum = conkey[1]
          JOIN pg_catalog.pg_attribute there ON there.attrelid = confrelid AND there.attnum = confkey[1]
         WHERE conname = $1`, [key]);
      return `(SELECT to_jsonb(r) FROM (SELECT ${inner.split(',').map(id).join(', ')} FROM public.${id(table)}
                WHERE ${id(fk.there)} = t.${id(fk.here)}) r) AS ${id(alias)}`;
    }))).join(', ');
  }

  function where(query: URLSearchParams, values: unknown[]): string {
    const conditions = [...query].filter(([name]) => !NOT_FILTERS.has(name)).map(([name, filter]) => {
      const [, operator, value] = /^(\w+)\.(.*)$/s.exec(filter) ?? [];
      if (COMPARISONS[operator]) return `${column(name)} ${COMPARISONS[operator]} $${values.push(value)}`;
      if (operator === 'in') return `${column(name)} = ANY($${values.push(value.slice(1, -1).split(','))})`;
      if (operator === 'is' && value === 'null') return `${column(name)} IS NULL`;
      throw new Error(`filter not supported here: ${name}=${filter}`);
    });
    return conditions.length ? ` WHERE ${conditions.join(' AND ')}` : '';
  }

  async function call(name: string, args: Record<string, unknown>): Promise<unknown> {
    const values: unknown[] = [];
    const list = Object.entries(args).map(([key, value]) => (
      `${id(key)} => $${values.push(value !== null && typeof value === 'object' ? JSON.stringify(value) : value)}`));
    const [{ set }] = await rowsOf('SELECT proretset AS set FROM pg_catalog.pg_proc WHERE proname = $1', [name]);
    const rows = await rowsOf(`SELECT to_jsonb(r) AS json FROM public.${id(name)}(${list.join(', ')}) r`, values);
    return set ? rows.map((row) => row.json) : rows[0].json;
  }

  const primaryKey = async (name: string): Promise<string[]> => (await rowsOf(`
    SELECT attname FROM pg_catalog.pg_index JOIN pg_catalog.pg_attribute ON attrelid = indrelid AND attnum = ANY(indkey)
     WHERE indrelid = $1::regclass AND indisprimary`, [`public.${name}`])).map((row) => row.attname);

  async function table(method: string, name: string, query: URLSearchParams, body: any, wants: string): Promise<any[]> {
    const from = `public.${id(name)}`;
    const values: unknown[] = [];
    let source = '';
    if (method === 'GET' || method === 'HEAD') {
      const order = query.get('order')?.split(',').map((term) => term.split('.'))
        .map(([name, direction]) => `${column(name)} ${direction === 'desc' ? 'DESC' : 'ASC'}`).join(', ');
      source = `SELECT * FROM ${from} t${where(query, values)}${order ? ` ORDER BY ${order}` : ''}`
        + (query.has('limit') ? ` LIMIT ${Number(query.get('limit'))}` : '');
    } else {
      // One row, or several in one statement: one that is refused stores none of them.
      const sent = [body].flat();
      values.push(JSON.stringify(method === 'POST' ? sent : body));
      const names = Object.keys(sent[0]).map(id);
      if (method === 'POST') {
        // An upsert names what makes two rows the same row, or means the primary key.
        const resolution = /resolution=(merge|ignore)-duplicates/.exec(wants)?.[1];
        const same = resolution && (query.get('on_conflict')?.split(',') ?? await primaryKey(name)).map((part) => id(part)).join(', ');
        const then = resolution === 'merge' ? `DO UPDATE SET ${names.map((part) => `${part} = EXCLUDED.${part}`).join(', ')}` : 'DO NOTHING';
        source = `INSERT INTO ${from} (${names.join(', ')}) SELECT ${names.join(', ')}
          FROM json_populate_recordset(NULL::${from}, $1::json)${same ? ` ON CONFLICT (${same}) ${then}` : ''} RETURNING *`;
      } else if (method === 'PATCH') {
        source = `UPDATE ${from} t SET ${names.map((column) => `${column} = new.${column}`).join(', ')}
          FROM json_populate_record(NULL::${from}, $1::json) new${where(query, values)} RETURNING t.*`;
      } else throw new Error(`method not supported here: ${method}`);
    }
    // PostgreSQL writes the JSON, so numbers and times look like in production.
    const rows = await rowsOf(`WITH t AS (${source})
      SELECT to_jsonb(r) AS json FROM (SELECT ${await columns(query.get('select') ?? '*')} FROM t) r`, values);
    return rows.map((row) => row.json);
  }

  return async (input, init) => {
    const { method, url, headers, body } = new Request(input, init);
    const { pathname, searchParams } = new URL(url);
    const name = pathname.replace('/rest/v1/', '');
    const sent = body ? await new Response(body).json() : null;
    const wants = `${headers.get('prefer')} ${headers.get('accept')}`;
    try {
      if (name.startsWith('rpc/')) return Response.json(await call(name.slice(4), sent) ?? null);
      const rows = await table(method, name, searchParams, sent, wants);
      if (method === 'HEAD') return new Response(null, { headers: { 'content-range': `*/${rows.length}` } });
      if (method !== 'GET' && !wants.includes('return=representation')) return new Response(null, { status: 204 });
      if (!wants.includes('vnd.pgrst.object')) return Response.json(rows);
      return rows.length === 1 ? Response.json(rows[0]) : Response.json({ code: 'PGRST116' }, { status: 406 });
    } catch (error: any) {
      onRefusal?.(`${method} ${name}: ${error.message}`);
      return Response.json({ code: error.code, message: error.message }, { status: error.code === '23505' ? 409 : 400 });
    }
  };
}
