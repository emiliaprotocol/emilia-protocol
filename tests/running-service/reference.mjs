// SPDX-License-Identifier: Apache-2.0
//
// Compares requests and answers with openapi.yaml, both ways: what it requires has
// to be there, and what is there has to be described.
import { readFileSync } from 'node:fs';

import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import { parse } from 'yaml';

const reference = parse(readFileSync(new URL('../../openapi.yaml', import.meta.url), 'utf8'));
const { paths, components } = reference;

/** Lets an object have only the members that its schema lists. */
function close(schema) {
  if (!schema || typeof schema !== 'object') return;
  if (schema.properties) schema.additionalProperties ??= false;
  Object.values(schema).forEach(close);
}
close(reference);

const ajv = addFormats(new Ajv({ strict: false, allErrors: true }));
const compiled = new Map();
function violations(what, schema, value) {
  if (!compiled.has(schema)) compiled.set(schema, ajv.compile({ components, ...schema }));
  const validate = compiled.get(schema);
  validate(value);
  return (validate.errors ?? []).map(({ instancePath, message, params }) =>
    `${what}${instancePath} ${message} ${JSON.stringify(params)}`);
}

const resolve = (node) => (node?.$ref ? node.$ref.slice(2).split('/').reduce((at, key) => at[key], reference) : node);
const json = (node) => resolve(node)?.content?.['application/json']?.schema;

const seen = new Set();

/** How a request (unless it is a mistake) and its answer differ from the reference. */
export function deviations({ path, body, mistake }, { status, body: answer }) {
  const [address] = path.split('?');
  const [template] = Object.keys(paths)
    .filter((name) => new RegExp(`^${name.replace(/\{\w+\}/g, '[^/]+')}$`).test(address))
    .sort((a, b) => a.split('{').length - b.split('{').length);
  const method = body === undefined ? 'get' : 'post';
  const operation = paths[template]?.[method];
  const response = json(operation?.responses[status]);
  if (!response) return [`${method} ${address}: openapi.yaml does not describe the ${status} answer`];
  seen.add(`${method} ${template} ${status}`);
  return [
    ...(body === undefined || mistake ? [] : violations('request', json(operation.requestBody), body)),
    ...violations('answer', response, answer),
  ];
}

/** The answers that the reference describes for paths like this, and that no request got. */
export function neverSeen(like) {
  return Object.keys(paths).filter((path) => like.test(path)).flatMap((path) =>
    Object.entries(paths[path]).flatMap(([method, { responses }]) =>
      Object.keys(responses).map((status) => `${method} ${path} ${status}`)))
    .filter((answer) => !seen.has(answer));
}
