/**
 * Tests for the BrowserMesh signaling server.
 *
 * Uses real HTTP + WebSocket connections against a server started on an
 * OS-assigned ephemeral port (port 0).  This avoids mocking and tests
 * the actual protocol end-to-end.
 */

import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from './index.mjs'
import WebSocket from 'ws'
import { SignalingClient } from '@johnhenry/browsermesh-core'

// ─── Helpers ──────────────────────────────────────────────────────────

/** Connect a WS client and return it with a message collector. */
function connect(port) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`)
    const messages = []
    ws.on('open', () => resolve({ ws, messages }))
    ws.on('message', (raw) => messages.push(JSON.parse(raw.toString())))
    ws.on('error', reject)
  })
}

/** Send a JSON message. */
function send(ws, data) {
  ws.send(JSON.stringify(data))
}

/** Wait until the messages array has at least `n` entries. */
function waitForMessages(messages, n, timeout = 2000) {
  return new Promise((resolve, reject) => {
    const start = Date.now()
    const check = () => {
      if (messages.length >= n) return resolve()
      if (Date.now() - start > timeout) return reject(new Error(`timeout waiting for ${n} messages, got ${messages.length}: ${JSON.stringify(messages)}`))
      setTimeout(check, 20)
    }
    check()
  })
}

/** Simple HTTP GET that returns parsed JSON. */
async function httpGet(port, path) {
  const res = await fetch(`http://127.0.0.1:${port}${path}`)
  return { status: res.status, body: await res.json() }
}

// stun-turn.mjs and GET /ice-servers are tested in ice.test.mjs

// ─── Signaling server integration tests ──────────────────────────────

describe('signaling server', () => {
  let instance
  let port

  beforeEach(async () => {
    instance = createServer({ port: 0 })
    port = await instance.listen(0, '127.0.0.1')
  })

  afterEach(async () => {
    await instance.close()
  })

  // ── HTTP endpoints ───────────────────────────────────────────────

  describe('HTTP', () => {
    it('GET /health returns ok with peer count', async () => {
      const { status, body } = await httpGet(port, '/health')
      assert.equal(status, 200)
      assert.equal(body.status, 'ok')
      assert.equal(body.peers, 0)
    })

    it('GET unknown path returns 404', async () => {
      const { status, body } = await httpGet(port, '/nope')
      assert.equal(status, 404)
      assert.equal(body.error, 'not found')
    })
  })

  // ── Registration ─────────────────────────────────────────────────

  describe('registration', () => {
    it('registers a client and confirms with registered message', async () => {
      const { ws, messages } = await connect(port)
      send(ws, { type: 'register', podId: 'pod-a' })
      await waitForMessages(messages, 2) // registered + peers

      assert.equal(messages[0].type, 'registered')
      assert.equal(messages[0].podId, 'pod-a')
      ws.close()
    })

    it('broadcasts peer list after registration', async () => {
      const { ws, messages } = await connect(port)
      send(ws, { type: 'register', podId: 'pod-a' })
      await waitForMessages(messages, 2)

      const peerMsg = messages.find(m => m.type === 'peers')
      assert.ok(peerMsg)
      assert.deepEqual(peerMsg.peers, ['pod-a'])
      ws.close()
    })

    it('rejects registration with missing podId', async () => {
      const { ws, messages } = await connect(port)
      send(ws, { type: 'register' })
      await waitForMessages(messages, 1)

      assert.equal(messages[0].type, 'error')
      assert.ok(messages[0].message.includes('first message'))
      ws.close()
    })

    it('rejects non-register first message', async () => {
      const { ws, messages } = await connect(port)
      send(ws, { type: 'offer', target: 'pod-b', sdp: '...' })
      await waitForMessages(messages, 1)

      assert.equal(messages[0].type, 'error')
      ws.close()
    })

    it('rejects duplicate podId', async () => {
      const a = await connect(port)
      send(a.ws, { type: 'register', podId: 'pod-dup' })
      await waitForMessages(a.messages, 2)

      const b = await connect(port)
      send(b.ws, { type: 'register', podId: 'pod-dup' })
      await waitForMessages(b.messages, 1)

      assert.equal(b.messages[0].type, 'error')
      assert.ok(b.messages[0].message.includes('already registered'))

      a.ws.close()
      b.ws.close()
    })

    it('rejects invalid JSON', async () => {
      const { ws, messages } = await connect(port)
      ws.send('not json {{{')
      await waitForMessages(messages, 1)

      assert.equal(messages[0].type, 'error')
      assert.ok(messages[0].message.includes('invalid JSON'))
      ws.close()
    })
  })

  // ── Message forwarding ───────────────────────────────────────────

  describe('forwarding', () => {
    it('forwards offer from source to target with source field', async () => {
      const a = await connect(port)
      const b = await connect(port)

      send(a.ws, { type: 'register', podId: 'pod-a' })
      await waitForMessages(a.messages, 2)

      send(b.ws, { type: 'register', podId: 'pod-b' })
      await waitForMessages(b.messages, 2)

      // Clear initial messages
      const bInitialCount = b.messages.length

      // pod-a sends offer to pod-b
      send(a.ws, { type: 'offer', target: 'pod-b', sdp: 'test-sdp' })
      await waitForMessages(b.messages, bInitialCount + 1)

      const forwarded = b.messages[b.messages.length - 1]
      assert.equal(forwarded.type, 'offer')
      assert.equal(forwarded.source, 'pod-a')
      assert.equal(forwarded.sdp, 'test-sdp')
      // target field should not be forwarded (it was destructured out)
      assert.equal(forwarded.target, undefined)

      a.ws.close()
      b.ws.close()
    })

    it('forwards answer messages', async () => {
      const a = await connect(port)
      const b = await connect(port)

      send(a.ws, { type: 'register', podId: 'pod-a' })
      send(b.ws, { type: 'register', podId: 'pod-b' })
      await waitForMessages(a.messages, 3) // registered + peers(a) + peers(a,b)
      await waitForMessages(b.messages, 2) // registered + peers(a,b)

      const aInitialCount = a.messages.length
      send(b.ws, { type: 'answer', target: 'pod-a', sdp: 'answer-sdp' })
      await waitForMessages(a.messages, aInitialCount + 1)

      const forwarded = a.messages[a.messages.length - 1]
      assert.equal(forwarded.type, 'answer')
      assert.equal(forwarded.source, 'pod-b')
      assert.equal(forwarded.sdp, 'answer-sdp')

      a.ws.close()
      b.ws.close()
    })

    it('forwards ice-candidate messages', async () => {
      const a = await connect(port)
      const b = await connect(port)

      send(a.ws, { type: 'register', podId: 'pod-a' })
      send(b.ws, { type: 'register', podId: 'pod-b' })
      await waitForMessages(a.messages, 2)
      await waitForMessages(b.messages, 2)

      const bInitialCount = b.messages.length
      send(a.ws, { type: 'ice-candidate', target: 'pod-b', candidate: { sdpMid: '0' } })
      await waitForMessages(b.messages, bInitialCount + 1)

      const forwarded = b.messages[b.messages.length - 1]
      assert.equal(forwarded.type, 'ice-candidate')
      assert.equal(forwarded.source, 'pod-a')
      assert.deepEqual(forwarded.candidate, { sdpMid: '0' })

      a.ws.close()
      b.ws.close()
    })

    it('forwards generic signal messages', async () => {
      const a = await connect(port)
      const b = await connect(port)

      send(a.ws, { type: 'register', podId: 'pod-a' })
      send(b.ws, { type: 'register', podId: 'pod-b' })
      await waitForMessages(a.messages, 2)
      await waitForMessages(b.messages, 2)

      const bInitialCount = b.messages.length
      send(a.ws, { type: 'signal', target: 'pod-b', data: { foo: 'bar' } })
      await waitForMessages(b.messages, bInitialCount + 1)

      const forwarded = b.messages[b.messages.length - 1]
      assert.equal(forwarded.type, 'signal')
      assert.equal(forwarded.source, 'pod-a')
      assert.deepEqual(forwarded.data, { foo: 'bar' })

      a.ws.close()
      b.ws.close()
    })

    it('returns error when target peer is not found', async () => {
      const a = await connect(port)
      send(a.ws, { type: 'register', podId: 'pod-a' })
      await waitForMessages(a.messages, 2)

      const initialCount = a.messages.length
      send(a.ws, { type: 'offer', target: 'pod-ghost', sdp: '...' })
      await waitForMessages(a.messages, initialCount + 1)

      const err = a.messages[a.messages.length - 1]
      assert.equal(err.type, 'error')
      assert.ok(err.message.includes('not found'))

      a.ws.close()
    })

    it('returns error when target field is missing', async () => {
      const a = await connect(port)
      send(a.ws, { type: 'register', podId: 'pod-a' })
      await waitForMessages(a.messages, 2)

      const initialCount = a.messages.length
      send(a.ws, { type: 'offer', sdp: '...' })
      await waitForMessages(a.messages, initialCount + 1)

      const err = a.messages[a.messages.length - 1]
      assert.equal(err.type, 'error')
      assert.ok(err.message.includes('target'))

      a.ws.close()
    })

    it('returns error for unknown message types', async () => {
      const a = await connect(port)
      send(a.ws, { type: 'register', podId: 'pod-a' })
      await waitForMessages(a.messages, 2)

      const initialCount = a.messages.length
      send(a.ws, { type: 'banana' })
      await waitForMessages(a.messages, initialCount + 1)

      const err = a.messages[a.messages.length - 1]
      assert.equal(err.type, 'error')
      assert.ok(err.message.includes('unknown'))

      a.ws.close()
    })
  })

  // ── Disconnection ────────────────────────────────────────────────

  describe('disconnection', () => {
    it('sends peer-left event when a client leaves', async () => {
      const a = await connect(port)
      const b = await connect(port)

      send(a.ws, { type: 'register', podId: 'pod-a' })
      send(b.ws, { type: 'register', podId: 'pod-b' })
      await waitForMessages(a.messages, 3) // registered + peers + peer-joined
      await waitForMessages(b.messages, 2)

      const aInitialCount = a.messages.length

      // pod-b disconnects
      b.ws.close()

      // pod-a should receive peer-left event
      await waitForMessages(a.messages, aInitialCount + 1)

      const leaveMsg = a.messages.find((m, i) => i >= aInitialCount && m.type === 'peer-left')
      assert.ok(leaveMsg)
      assert.equal(leaveMsg.podId, 'pod-b')

      a.ws.close()
    })

    it('updates health check after disconnect', async () => {
      const a = await connect(port)
      send(a.ws, { type: 'register', podId: 'pod-a' })
      await waitForMessages(a.messages, 2)

      let health = await httpGet(port, '/health')
      assert.equal(health.body.peers, 1)

      a.ws.close()

      // Wait a bit for cleanup
      await new Promise(r => setTimeout(r, 100))

      health = await httpGet(port, '/health')
      assert.equal(health.body.peers, 0)
    })
  })

  // ── Ping / keep-alive ────────────────────────────────────────────

  describe('ping', () => {
    it('responds to ping with pong', async () => {
      const a = await connect(port)
      send(a.ws, { type: 'register', podId: 'pod-a' })
      await waitForMessages(a.messages, 2)

      const initialCount = a.messages.length
      send(a.ws, { type: 'ping' })
      await waitForMessages(a.messages, initialCount + 1)

      const pong = a.messages[a.messages.length - 1]
      assert.equal(pong.type, 'pong')
      assert.equal(typeof pong.timestamp, 'number')

      a.ws.close()
    })
  })

  // ── Multi-peer scenario ──────────────────────────────────────────

  describe('multi-peer', () => {
    it('tracks three peers and broadcasts correctly', async () => {
      const a = await connect(port)
      const b = await connect(port)
      const c = await connect(port)

      send(a.ws, { type: 'register', podId: 'pod-a' })
      await waitForMessages(a.messages, 2)

      send(b.ws, { type: 'register', podId: 'pod-b' })
      await waitForMessages(b.messages, 2)

      send(c.ws, { type: 'register', podId: 'pod-c' })
      await waitForMessages(c.messages, 2)

      // Health should show 3 peers
      const { body } = await httpGet(port, '/health')
      assert.equal(body.peers, 3)

      // c's peers message should include all three
      const peersMsg = c.messages.find(m => m.type === 'peers')
      assert.ok(peersMsg)
      assert.ok(peersMsg.peers.includes('pod-a'))
      assert.ok(peersMsg.peers.includes('pod-b'))
      assert.ok(peersMsg.peers.includes('pod-c'))

      a.ws.close()
      b.ws.close()
      c.ws.close()
    })
  })
})

// ─── Origin restriction ──────────────────────────────────────────────

describe('origin restriction', () => {
  let instance
  let port

  beforeEach(async () => {
    instance = createServer({ port: 0, origins: 'http://localhost:3000,https://app.example' })
    port = await instance.listen(0, '127.0.0.1')
  })

  afterEach(async () => {
    await instance.close()
  })

  it('accepts connections with allowed origin', async () => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`, {
      headers: { origin: 'http://localhost:3000' },
    })
    const messages = []
    ws.on('message', (raw) => messages.push(JSON.parse(raw.toString())))

    await new Promise((resolve) => ws.on('open', resolve))

    send(ws, { type: 'register', podId: 'pod-allowed' })
    await waitForMessages(messages, 2)

    assert.equal(messages[0].type, 'registered')
    ws.close()
  })

  it('rejects connections with disallowed origin', async () => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`, {
      headers: { origin: 'http://evil.com' },
    })
    const messages = []
    ws.on('message', (raw) => messages.push(JSON.parse(raw.toString())))

    await new Promise((resolve) => ws.on('open', resolve))

    await waitForMessages(messages, 1)
    assert.equal(messages[0].type, 'error')
    assert.ok(messages[0].message.includes('origin'))

    // Connection should be closed by server
    await new Promise((resolve) => ws.on('close', resolve))
  })
})

// ─── Connection limits ──────────────────────────────────────────────

describe('signaling connection limits', () => {
  let instance
  let port

  beforeEach(async () => {
    instance = createServer({ port: 0, maxConnections: 2 })
    port = await instance.listen(0, '127.0.0.1')
  })

  afterEach(async () => {
    await instance.close()
  })

  it('rejects connections when at capacity', async () => {
    const a = await connect(port)
    const b = await connect(port)
    send(a.ws, { type: 'register', podId: 'pod-a' })
    send(b.ws, { type: 'register', podId: 'pod-b' })
    await waitForMessages(a.messages, 2)
    await waitForMessages(b.messages, 2)

    // Third connection should be rejected
    const c = await connect(port)
    await waitForMessages(c.messages, 1)

    assert.equal(c.messages[0].type, 'error')
    assert.ok(c.messages[0].message.includes('capacity'))

    await new Promise(resolve => c.ws.on('close', resolve))

    a.ws.close()
    b.ws.close()
  })
})

// ─── Rate limiting ──────────────────────────────────────────────────

describe('signaling rate limiting', () => {
  let instance
  let port

  beforeEach(async () => {
    instance = createServer({ port: 0, maxMessagesPerMinute: 3 })
    port = await instance.listen(0, '127.0.0.1')
  })

  afterEach(async () => {
    await instance.close()
  })

  it('rate limits forwarded messages', async () => {
    const a = await connect(port)
    const b = await connect(port)

    send(a.ws, { type: 'register', podId: 'pod-a' })
    send(b.ws, { type: 'register', podId: 'pod-b' })
    await waitForMessages(a.messages, 2)
    await waitForMessages(b.messages, 2)

    const aInitialCount = a.messages.length

    // Send 4 offers, 4th should be rate limited
    for (let i = 0; i < 4; i++) {
      send(a.ws, { type: 'offer', target: 'pod-b', sdp: `sdp-${i}` })
    }

    // Wait for rate limit error
    await waitForMessages(a.messages, aInitialCount + 1)

    const err = a.messages[a.messages.length - 1]
    assert.equal(err.type, 'error')
    assert.ok(err.message.includes('rate limit'))

    a.ws.close()
    b.ws.close()
  })
})

// ─── Encapsulated peers ─────────────────────────────────────────────

describe('signaling encapsulated peers', () => {
  let instance
  let port

  beforeEach(async () => {
    instance = createServer({ port: 0 })
    port = await instance.listen(0, '127.0.0.1')
  })

  afterEach(async () => {
    await instance.close()
  })

  it('exposes peerCount and listPeers instead of raw peers Map', async () => {
    assert.equal(instance.peerCount, 0)
    assert.deepEqual(instance.listPeers(), [])

    const a = await connect(port)
    send(a.ws, { type: 'register', podId: 'pod-a' })
    await waitForMessages(a.messages, 2)

    assert.equal(instance.peerCount, 1)
    assert.deepEqual(instance.listPeers(), ['pod-a'])

    a.ws.close()
  })
})

// ─── Incremental peer events ────────────────────────────────────────

describe('signaling incremental peer events', () => {
  let instance
  let port

  beforeEach(async () => {
    instance = createServer({ port: 0 })
    port = await instance.listen(0, '127.0.0.1')
  })

  afterEach(async () => {
    await instance.close()
  })

  it('sends peer-joined to existing peers on new registration', async () => {
    const a = await connect(port)
    send(a.ws, { type: 'register', podId: 'pod-a' })
    await waitForMessages(a.messages, 2) // registered + peers

    const aInitialCount = a.messages.length

    const b = await connect(port)
    send(b.ws, { type: 'register', podId: 'pod-b' })
    await waitForMessages(a.messages, aInitialCount + 1)

    const joinMsg = a.messages[a.messages.length - 1]
    assert.equal(joinMsg.type, 'peer-joined')
    assert.equal(joinMsg.podId, 'pod-b')

    // New peer gets full list
    await waitForMessages(b.messages, 2)
    const peersMsg = b.messages.find(m => m.type === 'peers')
    assert.ok(peersMsg)
    assert.ok(peersMsg.peers.includes('pod-a'))
    assert.ok(peersMsg.peers.includes('pod-b'))

    a.ws.close()
    b.ws.close()
  })

  it('sends peer-left to remaining peers on disconnect', async () => {
    const a = await connect(port)
    const b = await connect(port)

    send(a.ws, { type: 'register', podId: 'pod-a' })
    send(b.ws, { type: 'register', podId: 'pod-b' })
    await waitForMessages(a.messages, 3) // registered + peers + peer-joined
    await waitForMessages(b.messages, 2) // registered + peers

    const aInitialCount = a.messages.length

    b.ws.close()
    await waitForMessages(a.messages, aInitialCount + 1)

    const leaveMsg = a.messages[a.messages.length - 1]
    assert.equal(leaveMsg.type, 'peer-left')
    assert.equal(leaveMsg.podId, 'pod-b')

    a.ws.close()
  })
})

// AUTH_MODE=authenticated is tested in auth.test.mjs

// ─── AUTH_MODE=open ─────────────────────────────────────────────────

describe('signaling AUTH_MODE=open', () => {
  it('does not require signature', async () => {
    const instance = createServer({ port: 0, authMode: 'open' })
    const port = await instance.listen(0, '127.0.0.1')

    const { ws, messages } = await connect(port)
    send(ws, { type: 'register', podId: 'pod-open' })
    await waitForMessages(messages, 2)

    assert.equal(messages[0].type, 'registered')

    ws.close()
    await instance.close()
  })
})

// ─── Real cross-package integration: @johnhenry/browsermesh-core's
// SignalingClient against this real server ────────────────────────────
//
// Everything above tests this server's protocol using raw `ws` messages
// shaped BY HAND to match it. That's the right unit-level test for the
// server itself, but it can't catch a client-side bug where the actual
// SignalingClient library sends a DIFFERENT shape than this server
// expects -- which is exactly what happened before browsermesh-core
// 0.2.2 (SignalingClient sent "to", this server has only ever read
// "target"; every real offer/answer/ice-candidate was silently
// rejected). This exercises the real published client against the
// real server, no hand-shaped messages on either side.

describe('a connection that is closing cannot register any more', () => {
  let instance
  afterEach(() => instance.close())

  for (const [refused, podId, code] of [['a taken pod id', 'taken', 4409], ['an invalid pod id', 'x'.repeat(129), 4400]]) {
    it(`after ${refused}, also with a free one`, async () => {
      instance = createServer({ port: 0, env: { OPEN_MODE_HANDOVER_MS: '0' } })
      const port = await instance.listen(0, '127.0.0.1')
      const a = await connect(port)
      send(a.ws, { type: 'register', podId: 'taken' })
      await waitForMessages(a.messages, 2)
      const b = await connect(port)
      const closed = new Promise((resolve) => b.ws.on('close', resolve))
      send(b.ws, { type: 'register', podId })
      send(b.ws, { type: 'register', podId: 'free' }) // before the refusal has arrived
      assert.equal(await closed, code)
      assert.deepEqual(b.messages.map((m) => m.type), ['error'])
      // An answer to this one comes after whatever the server sent about the other one.
      send(a.ws, { type: 'ping' })
      await waitForMessages(a.messages, 3)
      assert.deepEqual(a.messages.map((m) => m.type), ['registered', 'peers', 'pong'], 'nobody was told of it')
      assert.deepEqual(instance.listPeers(), ['taken'])
      a.ws.close()
    })
  }
})

describe('real SignalingClient (browsermesh-core) against this real server', () => {
  let instance
  let port

  beforeEach(async () => {
    instance = createServer({ port: 0, authMode: 'open' })
    port = await instance.listen(0, '127.0.0.1')
  })

  afterEach(async () => {
    await instance.close()
  })

  it('two real SignalingClients exchange an offer/answer/ice-candidate round trip', async () => {
    const alice = new SignalingClient({
      url: `ws://127.0.0.1:${port}`,
      localPodId: 'pod-alice',
      _WebSocket: WebSocket,
    })
    const bob = new SignalingClient({
      url: `ws://127.0.0.1:${port}`,
      localPodId: 'pod-bob',
      _WebSocket: WebSocket,
    })

    await alice.connect()
    await bob.connect()

    const bobReceivedOffer = new Promise((resolve) => {
      bob.onOffer((data, fromPodId) => resolve({ data, fromPodId }))
    })
    alice.sendOffer('pod-bob', { sdp: 'real-offer-sdp' })
    const offerResult = await bobReceivedOffer
    assert.equal(offerResult.fromPodId, 'pod-alice')
    assert.deepEqual(offerResult.data.offer, { sdp: 'real-offer-sdp' })

    const aliceReceivedAnswer = new Promise((resolve) => {
      alice.onAnswer((data, fromPodId) => resolve({ data, fromPodId }))
    })
    bob.sendAnswer('pod-alice', { sdp: 'real-answer-sdp' })
    const answerResult = await aliceReceivedAnswer
    assert.equal(answerResult.fromPodId, 'pod-bob')
    assert.deepEqual(answerResult.data.answer, { sdp: 'real-answer-sdp' })

    const bobReceivedIce = new Promise((resolve) => {
      bob.onIceCandidate((data, fromPodId) => resolve({ data, fromPodId }))
    })
    alice.sendIceCandidate('pod-bob', { candidate: 'real-ice-candidate' })
    const iceResult = await bobReceivedIce
    assert.equal(iceResult.fromPodId, 'pod-alice')
    assert.deepEqual(iceResult.data.candidate, { candidate: 'real-ice-candidate' })

    alice.disconnect()
    bob.disconnect()
  })
})

describe('peer-gone: who is told that a connection has closed', () => {
  let instance
  let port
  let time

  const start = async (opts = {}) => {
    time = 1_000_000
    instance = createServer({ port: 0, now: () => time, ...opts })
    port = await instance.listen(0, '127.0.0.1')
  }
  afterEach(() => instance.close())

  const join = async (podId) => {
    const pod = await connect(port)
    send(pod.ws, { type: 'register', podId })
    await waitForMessages(pod.messages, 1)
    pod.of = (type) => pod.messages.filter((m) => m.type === type)
    pod.tell = async (other, target, n) => {
      send(pod.ws, { type: 'signal', target, n, sourceSession: 'made up' })
      await until(() => other.messages.some((m) => m.n === n), `message ${n}`)
      return other.messages.find((m) => m.n === n)
    }
    return pod
  }
  const until = async (check, what) => {
    for (const end = Date.now() + 2000; !check();) {
      if (Date.now() > end) throw new Error(`timeout waiting for ${what}`)
      await new Promise((r) => setTimeout(r, 10))
    }
  }
  const closed = async (pod, podId) => {
    pod.ws.close()
    await until(() => !instance.listPeers().includes(podId), `${podId} to leave`)
    await new Promise((r) => setTimeout(r, 50))
  }

  for (const peerDiscovery of ['all', 'none']) {
    it(`those that it exchanged messages with, by the session of its messages (PEER_DISCOVERY=${peerDiscovery})`, async () => {
      await start({ env: { PEER_DISCOVERY: peerDiscovery } })
      const [a, b, c, d, e] = [await join('a'), await join('b'), await join('c'), await join('d'), await join('e')]
      const { sourceSession } = await a.tell(b, 'b', 1)
      await b.tell(a, 'a', 2)
      await a.tell(c, 'c', 3) // c never wrote to a
      await d.tell(a, 'a', 4) // a never wrote to d
      assert.match(sourceSession, /^[\w-]{16}$/)
      assert.notEqual((await b.tell(a, 'a', 5)).sourceSession, sourceSession)
      await closed(a, 'a')
      assert.deepEqual(b.of('peer-gone'), [{ type: 'peer-gone', podId: 'a', session: sourceSession }])
      for (const other of [c, d, e]) assert.deepEqual(other.of('peer-gone'), [])
      const again = await join('a')
      assert.notEqual((await again.tell(b, 'b', 6)).sourceSession, sourceSession, 'a new page is another session')
      for (const pod of [b, c, d, e, again]) pod.ws.close()
    })
  }

  it('not when it was more than a minute ago', async () => {
    await start()
    const [a, b] = [await join('a'), await join('b')]
    await a.tell(b, 'b', 1)
    await b.tell(a, 'a', 2)
    time += 61_000
    await b.tell(a, 'a', 3) // one way does not count
    await closed(a, 'a')
    assert.deepEqual(b.of('peer-gone'), [])
    b.ws.close()
  })

  it('many strangers do not push out a pod that it talks to', async () => {
    await start()
    const [a, b] = [await join('a'), await join('b')]
    await a.tell(b, 'b', 1)
    await b.tell(a, 'a', 2)
    const strangers = []
    for (let i = 0; i < 70; i += 1) {
      const stranger = await join(`s${i}`)
      await stranger.tell(a, 'a', 100 + i)
      strangers.push(stranger)
    }
    await closed(a, 'a')
    assert.equal(b.of('peer-gone').length, 1)
    for (const pod of [b, ...strangers]) pod.ws.close()
  })
})
