// SPDX-License-Identifier: Apache-2.0
/** Compares what the service really gets and answers with a published API description. */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import YAML from 'yaml';
import type { Exchange } from './trust-receipt-service.js';

/**
 * Returns a function that lists where an exchange differs from the description. Only paths
 * that match `only` are compared, and a request that is refused as malformed need not match.
 */
export function apiDescription(file: string, only: RegExp) {
  const description = YAML.parse(readFileSync(path.resolve(import.meta.dirname, '../..', file), 'utf8'));
  const ajv = addFormats(new Ajv({ strict: false, allErrors: true }));
  ajv.addSchema(description, file);
  const paths = Object.keys(description.paths).filter((name) => only.test(name))
    .map((name) => ({ name, matches: new RegExp(`^${name.replace(/\{\w+\}/g, '[^/]+')}$`) }));

  const compare = (where: string, value: unknown) => {
    const pointer = `${where}/content/application~1json/schema`.replaceAll('{', '%7B').replaceAll('}', '%7D');
    const validate = ajv.getSchema(`${file}#/paths/${pointer}`);
    if (!validate) return [`${file} does not describe ${where}`];
    return validate(value) ? [] : [`${file} ${where}: ${ajv.errorsText(validate.errors)}`];
  };
  return ({ request, sent, status, answer }: Exchange): string[] => {
    const [method, url] = request.split(' ');
    const found = paths.find(({ matches }) => matches.test(url.split('?')[0]));
    if (!found) return [];
    const operation = `${found.name.replaceAll('/', '~1')}/${method.toLowerCase()}`;
    return [
      ...(sent && status !== 400 ? compare(`${operation}/requestBody`, sent) : []),
      ...(status < 300 ? compare(`${operation}/responses/${status}`, answer) : []),
    ];
  };
}
