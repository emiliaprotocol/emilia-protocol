// SPDX-License-Identifier: Apache-2.0
//
// Loopback stand-ins for the two production hosts, to test what a client does
// with its default settings. The bare domain answers every request with a 308
// to www, and only www serves the API. Requests go through the real fetch, so
// refusing the redirect or dropping a header is Node's behavior, not a mock's.
import { createServer } from 'node:http';

async function listen(handler) {
  const server = createServer(handler);
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  return { server, origin: `http://127.0.0.1:${server.address().port}` };
}

// Records each request, then answers it.
const recording = (received, answer) => (request, response) => {
  let body = '';
  request.setEncoding('utf8');
  request.on('data', (chunk) => { body += chunk; });
  request.on('end', () => {
    received.push({ method: request.method, path: request.url, headers: request.headers, body });
    answer(request, response);
  });
};

async function stop({ server }) {
  server.closeAllConnections();
  await new Promise((resolve) => { server.close(resolve); });
}

/**
 * Start both hosts. `received` lists what www was sent, in order. `fetch` sends
 * a request for either production host to its stand-in, and fails for any other
 * host as an unknown name would.
 */
export async function startProductionHosts(reply = { status: 'ready' }) {
  const received = [];
  const www = await listen(recording(received, (_request, response) => {
    response.setHeader('content-type', 'application/json');
    response.end(JSON.stringify(reply));
  }));
  const bare = await listen((request, response) => {
    request.resume();
    response.writeHead(308, { location: `${www.origin}${request.url}` });
    response.end('Redirecting...\n');
  });

  const realFetch = globalThis.fetch;
  const standIns = new Map([
    ['https://emiliaprotocol.ai', bare.origin],
    ['https://www.emiliaprotocol.ai', www.origin],
  ]);
  return {
    received,
    async fetch(input, init) {
      const url = new URL(input);
      const standIn = standIns.get(url.origin);
      if (!standIn) throw new TypeError(`fetch failed: no production host at ${url.origin}`);
      return realFetch(`${standIn}${url.pathname}${url.search}`, init);
    },
    async close() {
      await Promise.all([stop(www), stop(bare)]);
    },
  };
}

/**
 * Start a host that redirects to a second one. Both give the same `reply`, the
 * first in the body of its redirect, so a client that follows the redirect or
 * reads its body gets an answer it could act on. `received` lists what the
 * configured host was sent and `elsewhere` what the target was sent. Requests
 * for which `redirects` is false are answered normally.
 */
export async function startRedirectingHost({ status, reply, redirects = () => true }) {
  const send = (response, code, headers = {}) => {
    response.writeHead(code, { 'content-type': 'application/json', ...headers });
    response.end(JSON.stringify(reply));
  };
  const received = [];
  const elsewhere = [];
  const second = await listen(recording(elsewhere, (_request, response) => send(response, 200)));
  const target = `http://localhost:${second.server.address().port}`;
  const configured = await listen(recording(received, (request, response) => {
    if (redirects(request)) send(response, status, { location: `${target}${request.url}?token=private` });
    else send(response, 200);
  }));
  return {
    origin: configured.origin,
    target,
    received,
    elsewhere,
    async close() {
      await Promise.all([stop(configured), stop(second)]);
    },
  };
}
