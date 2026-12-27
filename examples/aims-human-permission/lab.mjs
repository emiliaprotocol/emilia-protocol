// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { isDeepStrictEqual as same } from 'node:util'
import { randomUUID, generateKeyPairSync, createHash } from 'node:crypto'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { Server } from '@modelcontextprotocol/sdk/server/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import {
  ListToolsRequestSchema,
  CallToolRequestSchema,
} from '@modelcontextprotocol/sdk/types.js'
import { SignJWT, jwtVerify } from 'jose'
import {
  createEvidenceChallenge,
  createEvidenceChallengeProblem,
  parseEvidenceChallengeProblem,
} from '../../lib/negotiate/evidence-challenge.js'
import { artifactDigest } from '../../lib/evidence/evidence-graph.js'
const keys = () => generateKeyPairSync('ec', { namedCurve: 'P-256' })
const issuer = keys(),
  supplier = keys(),
  buyer = keys()
const AS = 'https://as.example',
  RS = 'https://seller.example',
  clientId = 'test-agent'
const original = { order: 'PO-84', quantity: 50, desk: 'Desk 1' }
const details = (a) => [{ type: 'sample_order', actions: ['submit'], ...a }]
const digest = (s) => 'sha256:' + createHash('sha256').update(s).digest('hex')
const sign = (key, typ, iss, aud, claims) =>
  new SignJWT(claims)
    .setIssuer(iss)
    .setAudience(aud)
    .setProtectedHeader({ alg: 'ES256', typ })
    .setIssuedAt()
    .setExpirationTime('120s')
    .setJti(randomUUID())
    .sign(key.privateKey)
async function verify(jwt, key, typ, iss, aud) {
  const { payload: p } = await jwtVerify(jwt, key.publicKey, {
    algorithms: ['ES256'],
    typ,
    issuer: iss,
    audience: aud,
    requiredClaims: ['exp', 'iat', 'jti', 'txn'],
    maxTokenAge: '120s',
  })
  assert.equal(p.aud, aud)
  assert.ok(typeof p.txn === 'string' && p.txn.length)
  return p
}
const inspect = (jwt) =>
  verify(jwt, supplier, 'txn-authz-challenge+jwt', RS, AS)
const redeemed = new Set()
async function exchange(form, approve) {
  assert.equal(
    form.get('grant_type'),
    'urn:ietf:params:oauth:grant-type:txn-authz-challenge',
  )
  const p = await inspect(form.get('transaction_challenge'))
  assert(!redeemed.has(p.jti), 'already redeemed')
  redeemed.add(p.jti)
  if (!approve) return { error: 'access_denied' }
  return {
    token_type: 'Bearer',
    access_token: await sign(issuer, 'at+jwt', AS, RS, {
      txn: p.txn,
      client_id: clientId,
      sub: 'buyer.example',
      authorization_details: p.authorization_details,
    }),
  }
}
const scope = {
  requirement: 'authorization_receipt',
  revocation_required: ['authorization_receipt'],
}
let received = {}
const fresh = (requireProof = true) => ({
  txn: randomUUID(),
  requireProof,
  current: /** @type {boolean | undefined} */ (true),
  accepted: 0,
  challenge: '',
  token: /** @type {string | undefined} */ (undefined),
  artifact: '',
  host: '',
  problem:
    /** @type {ReturnType<typeof createEvidenceChallengeProblem> | undefined} */ (
      undefined
    ),
  pending:
    /** @type {ReturnType<typeof parseEvidenceChallengeProblem> | undefined} */ (
      undefined
    ),
})
let state = fresh()
const start = (requireProof = true) => {
  received = {}
  state = fresh(requireProof)
}
async function submit(args) {
  const s = state
  if (
    !same(Object.keys(args).sort(), ['desk', 'order', 'quantity']) ||
    args.order !== 'PO-84' ||
    !Number.isSafeInteger(args.quantity) ||
    args.quantity <= 0 ||
    !['Desk 1', 'Desk 4'].includes(args.desk)
  )
    return 'incomplete'
  const action = { order: args.order, quantity: args.quantity, desk: args.desk }
  if (s.accepted) return 'already recorded'
  if (!s.token) {
    s.challenge ||= await sign(supplier, 'txn-authz-challenge+jwt', RS, AS, {
      txn: s.txn,
      authorization_details: details(action),
      reason: 'Approve this exact order',
    })
    return 'OAuth required'
  }
  const grant = await verify(s.token, issuer, 'at+jwt', AS, RS)
  if (
    grant.txn !== s.txn ||
    grant.client_id !== clientId ||
    grant.sub !== 'buyer.example' ||
    !same(grant.authorization_details, details(action))
  )
    return 'grant mismatch'
  if (s.requireProof) {
    if (!s.host || !s.artifact) {
      s.problem ??= createEvidenceChallengeProblem(
        createEvidenceChallenge(action, scope, {
          present_as: ['example-jws-v1'],
          expires_at: new Date(Date.now() + 90000).toISOString(),
        }),
      )
      return 'evidence required'
    }
    assert.ok(s.problem)
    const c = parseEvidenceChallengeProblem(s.problem)
    if (!same(c.present_as, ['example-jws-v1']))
      return 'unsupported presentation'
    if (
      Date.parse(c.expires_at) <= Date.now() ||
      c.action_digest !== artifactDigest(action)
    )
      return 'stale challenge'
    const host = await verify(s.host, supplier, 'example-binding+jwt', RS, RS)
    const ref = host.human_authorization_ref
    if (
      host.txn !== grant.txn ||
      !same(host.action, action) ||
      ref.format !== 'example-jws-v1' ||
      ref.digest !== digest(s.artifact)
    )
      return 'wrong reference'
    const proof = await verify(
      s.artifact,
      buyer,
      'sample-approval+jwt',
      'buyer.example',
      RS,
    )
    if (
      proof.txn !== grant.txn ||
      proof.sub !== 'Alex Example' ||
      proof.nonce !== c.nonce ||
      proof.challenge_id !== c.challenge_id ||
      !same(proof.action, action)
    )
      return 'proof mismatch'
  }
  if (s.current === false) return 'withdrawn'
  if (s.current !== true) return 'authority unavailable'
  if (s.accepted) return 'already recorded'
  s.accepted++
  return 'recorded'
}
const server = new Server(
  { name: 'supplier', version: '1' },
  { capabilities: { tools: {} } },
)
server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'submit_order',
      description: 'Submit a fictional laptop order',
      inputSchema: {
        type: 'object',
        properties: {
          order: { type: 'string' },
          quantity: { type: 'integer' },
          desk: { type: 'string' },
        },
        required: ['order', 'quantity', 'desk'],
        additionalProperties: false,
      },
    },
  ],
}))
server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
  assert.equal(params.name, 'submit_order')
  let result
  try {
    result = await submit(params.arguments)
  } catch (e) {
    if (!e.code?.startsWith('ERR_J')) throw e
    result = 'invalid credential'
  }
  /** @type {Record<string, unknown>} */
  const meta = {}
  if (result === 'OAuth required')
    meta['example.org/transaction_challenge'] = state.challenge
  if (result === 'evidence required')
    meta['example.org/problem'] = state.problem
  return {
    content: [{ type: 'text', text: result }],
    isError: result !== 'recorded',
    _meta: meta,
  }
})
const client = new Client({ name: 'order-client', version: '1' })
const [left, right] = InMemoryTransport.createLinkedPair()
await server.connect(right)
await client.connect(left)
assert.equal((await client.listTools()).tools[0].name, 'submit_order')
const call = (args = original) =>
  client.callTool({ name: 'submit_order', arguments: args }).then((r) => {
    received = r._meta ?? {}
    assert.ok(Array.isArray(r.content) && r.content[0]?.type === 'text')
    return r.content[0].text
  })
function form() {
  return new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:txn-authz-challenge',
    transaction_challenge: received['example.org/transaction_challenge'],
  })
}
async function approve(order = original) {
  assert.equal(await call(order), 'OAuth required')
  const p = await inspect(received['example.org/transaction_challenge'])
  assert.deepEqual(p.authorization_details, details(order))
  assert.equal(p.txn, state.txn)
  state.token = (await exchange(form(), true)).access_token
}
async function attach(action = original, key = buyer) {
  assert.ok(state.pending)
  const { nonce, challenge_id } = state.pending
  assert.ok(nonce && challenge_id)
  state.artifact = await sign(key, 'sample-approval+jwt', 'buyer.example', RS, {
    sub: 'Alex Example',
    txn: state.txn,
    nonce,
    challenge_id,
    action,
  })
  await bind(state.artifact)
}
async function bind(bytes) {
  const grant = await verify(state.token, issuer, 'at+jwt', AS, RS)
  const { order, quantity, desk } = grant.authorization_details[0]
  state.host = await sign(supplier, 'example-binding+jwt', RS, RS, {
    txn: grant.txn,
    action: { order, quantity, desk },
    human_authorization_ref: {
      format: 'example-jws-v1',
      digest: digest(bytes),
    },
  })
}
async function expect(label, outcome, args) {
  const actual = await call(args)
  assert.equal(actual, outcome)
  if (actual === 'evidence required') {
    state.pending = parseEvidenceChallengeProblem(
      received['example.org/problem'],
    )
    assert.deepEqual(state.pending.present_as, ['example-jws-v1'])
    assert.equal(state.pending.action_digest, artifactDigest(args ?? original))
  }
  assert.equal(
    state.accepted,
    ['recorded', 'already recorded'].includes(actual) ? 1 : 0,
  )
  console.log(label, '→', actual)
}
try {
  start(false)
  await approve()
  await expect('OAuth suffices under local policy', 'recorded')
  await expect('Repeated request', 'already recorded')
  start()
  await expect('No grant', 'OAuth required')
  assert.equal((await exchange(form(), false)).error, 'access_denied')
  await assert.rejects(exchange(form(), true), /already redeemed/)
  assert.equal(state.accepted, 0)
  console.log('Declined, no token → no order recorded')
  start()
  await approve()
  await expect('Changed quantity', 'grant mismatch', {
    ...original,
    quantity: 500,
  })
  await expect('Changed desk', 'grant mismatch', {
    ...original,
    desk: 'Desk 4',
  })
  await expect('Missing desk', 'incomplete', { order: 'PO-84', quantity: 50 })
  await expect('Valid grant, additional evidence policy', 'evidence required')
  assert.ok(state.problem)
  assert.equal(state.problem.status, 403)
  assert.equal(
    state.problem.body.evidence_challenge.required_evidence[0].type,
    'authorization_receipt',
  )
  await attach()
  const grant = state.token,
    previous = state.artifact
  const method = state.problem.body.evidence_challenge.present_as
  state.problem.body.evidence_challenge.present_as = ['unsupported']
  await expect('Unrecognized presentation method', 'unsupported presentation')
  state.problem.body.evidence_challenge.present_as = method
  state.token = undefined
  await expect('Approval alone', 'OAuth required')
  state.token = grant
  await attach({ ...original, desk: 'Desk 4' })
  await expect('Signed different approval', 'proof mismatch')
  await attach(original, keys())
  await expect('Untrusted approval key', 'invalid credential')
  await attach()
  await bind('other')
  await expect('Wrong evidence reference', 'wrong reference')
  await attach()
  state.current = false
  await expect('Withdrawn', 'withdrawn')
  state.current = undefined
  await expect('Cannot confirm authority', 'authority unavailable')
  start()
  await approve()
  await expect('New transaction', 'evidence required')
  state.artifact = previous
  await bind(previous)
  await expect('Previous approval for identical terms', 'proof mismatch')
  await attach()
  const result = await Promise.all([call(), call()])
  assert.deepEqual(result.sort(), ['already recorded', 'recorded'])
  assert.equal(state.accepted, 1)
  console.log('Concurrent requests → one simulated record')
  start()
  const revised = { ...original, desk: 'Desk 4' }
  await approve(revised)
  await expect('New grant for Desk 4', 'evidence required', revised)
  await attach(revised)
  await expect('Fresh Desk 4 approval', 'recorded', revised)
} finally {
  await client.close()
  await server.close()
}
