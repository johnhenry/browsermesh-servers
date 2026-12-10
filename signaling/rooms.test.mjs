// The room relay at /signal/<room> (rooms.mjs), held to the same behaviour as the peer-link relay of an in-browser container app.
import { test, describe, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { WebSocket } from 'ws'
import { createServer } from './index.mjs'

const R = (n) => 'room-' + n + '-' + Math.random().toString(36).slice(2, 8)
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

async function start(opts = {}) {
  const s = createServer({ env: {}, ...opts })
  const port = await s.listen(0, '127.0.0.1')
  return { s, port, url: (room) => `ws://127.0.0.1:${port}/signal/${room}` }
}
function connect(url, headers) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers })
    ws.once('open', () => resolve(ws))
    ws.once('unexpected-response', (_q, res) => reject(Object.assign(new Error('HTTP ' + res.statusCode), { status: res.statusCode })))
    ws.once('error', reject)
  })
}
const nextMsg = (ws, ms = 1000) => new Promise((resolve, reject) => { const t = setTimeout(() => reject(new Error('timeout')), ms); ws.once('message', (d) => { clearTimeout(t); resolve(d.toString()) }) })
const closed = (ws) => new Promise((r) => ws.once('close', (c) => r(c)))
const silent = async (ws, ms = 150) => { let got = false; const f = () => (got = true); ws.on('message', f); await sleep(ms); ws.off('message', f); return !got }

describe('room relay', () => {
  let srv
  before(async () => { srv = await start({ rooms: { connectsPerMinutePerIp: 400, maxMembers: 4 } }) })
  after(async () => { await srv.s.close() })

  test('forwards text verbatim to every OTHER member of the same room, never to the sender or other rooms', async () => {
    const room = R('a')
    const [a, b, c, other] = await Promise.all([connect(srv.url(room)), connect(srv.url(room)), connect(srv.url(room)), connect(srv.url(R('b')))])
    const payload = JSON.stringify({ t: 'offer', sdp: 'x'.repeat(5000), n: [1, 2, 3] })
    const [mb, mc] = [nextMsg(b), nextMsg(c)]
    a.send(payload)
    assert.equal(await mb, payload); assert.equal(await mc, payload)
    assert.ok(await silent(a)); assert.ok(await silent(other))
    for (const w of [a, b, c, other]) w.close()
  })

  test('nothing is stored: a late joiner receives nothing from before', async () => {
    const room = R('late')
    const a = await connect(srv.url(room)); const b = await connect(srv.url(room))
    a.send('secret-1'); await nextMsg(b)
    const late = await connect(srv.url(room))
    assert.ok(await silent(late, 200))
    for (const w of [a, b, late]) w.close()
  })

  test('rooms vanish when empty', async () => {
    for (let i = 0; i < 50 && srv.s.rooms.stats().rooms > 0; i++) await sleep(20)
    const before = srv.s.rooms.stats().rooms
    const a = await connect(srv.url(R('gone')))
    assert.equal(srv.s.rooms.stats().rooms, before + 1)
    a.close(); await closed(a); await sleep(50)
    assert.equal(srv.s.rooms.stats().rooms, before)
  })

  test('max members per room (4 here): the next one is refused with 429, and a freed slot is usable', async () => {
    const room = R('full')
    const ms = await Promise.all([1, 2, 3, 4].map(() => connect(srv.url(room))))
    await assert.rejects(connect(srv.url(room)), (e) => e.status === 429)
    ms[0].close(); await closed(ms[0]); await sleep(30)
    const again = await connect(srv.url(room))
    for (const w of [...ms.slice(1), again]) w.close()
  })

  test('messages over 64 KiB close the socket with 1009; binary frames with 1003; exactly 64 KiB passes', async () => {
    const a = await connect(srv.url(R('big'))), b = await connect(srv.url(R('bin')))
    const c1 = closed(a); a.send('x'.repeat(64 * 1024 + 1))
    assert.equal(await c1, 1009)
    const c2 = closed(b); b.send(Buffer.from([1, 2, 3]))
    assert.equal(await c2, 1003)
    const room = R('edge'); const p = await connect(srv.url(room)), q = await connect(srv.url(room))
    const m = nextMsg(q); p.send('y'.repeat(64 * 1024))
    assert.equal((await m).length, 64 * 1024)
    p.close(); q.close()
  })

  test('per-socket rate limit closes a flooding socket with 1008; other members are unaffected', async () => {
    const room = R('flood')
    const a = await connect(srv.url(room)), b = await connect(srv.url(room))
    const c = closed(a)
    for (let i = 0; i < 200; i++) a.send('m' + i)
    assert.equal(await c, 1008)
    const d = await connect(srv.url(room)); const m = nextMsg(d); b.send('still here')
    assert.equal(await m, 'still here')
    b.close(); d.close()
  })

  test('bad room names are 404; with ORIGINS unset any page may use it', async () => {
    for (const r of ['x', 'a/b', 'has%20space', 'a'.repeat(65), '']) {
      await assert.rejects(connect(srv.url(r)), (e) => e.status === 404, JSON.stringify(r))
    }
    for (const origin of ['https://any.example', 'http://localhost:5173']) (await connect(srv.url(R('o')), { Origin: origin })).close()
  })

  test('a plain (non-upgrade) request gets 426', async () => {
    const r = await fetch(`http://127.0.0.1:${srv.port}/signal/abcdef123`)
    assert.equal(r.status, 426)
    assert.match(r.headers.get('content-type'), /text\/plain/)
  })

  test('the pod-id protocol still answers on every other path, beside the rooms', async () => {
    const ws = await connect(`ws://127.0.0.1:${srv.port}/`)
    const m = nextMsg(ws)
    ws.send(JSON.stringify({ type: 'register', podId: 'pod-' + Math.random().toString(36).slice(2) }))
    assert.equal(JSON.parse(await m).type, 'registered')
    ws.close()
  })
})

describe('room relay: configuration', () => {
  test('ORIGINS applies: an origin not listed is refused with 403, a listed one passes', async () => {
    const { s, url } = await start({ origins: 'https://app.example' })
    try {
      await assert.rejects(connect(url(R('o')), { Origin: 'https://evil.example' }), (e) => e.status === 403)
      await assert.rejects(connect(url(R('o'))), (e) => e.status === 403) // no Origin at all, as for the pod-id protocol
      ;(await connect(url(R('o')), { Origin: 'https://app.example' })).close()
    } finally { await s.close() }
  })

  test('per-address connection rate limit (5 a minute here)', async () => {
    const { s, url } = await start({ rooms: { connectsPerMinutePerIp: 5, maxRoomsPerIp: 50 } })
    try {
      const open = []
      for (let i = 0; i < 5; i++) open.push(await connect(url(R('rl'))))
      await assert.rejects(connect(url(R('rl'))), (e) => e.status === 429)
      for (const w of open) w.close()
    } finally { await s.close() }
  })

  test('per-address room limit (2 here): a third distinct room is 429, another socket in an open room is not', async () => {
    const { s, url } = await start({ rooms: { maxRoomsPerIp: 2 } })
    try {
      const r1 = R('p'), r2 = R('q')
      const a = await connect(url(r1)), b = await connect(url(r2))
      await assert.rejects(connect(url(R('r'))), (e) => e.status === 429)
      const c = await connect(url(r1))
      for (const w of [a, b, c]) w.close()
    } finally { await s.close() }
  })

  test('SIGNAL_ROOMS=off: no room relay, /signal/ is the pod-id protocol as before', async () => {
    const { s, port, url } = await start({ env: { SIGNAL_ROOMS: 'off' } })
    try {
      assert.equal(s.rooms, null)
      const ws = await connect(url(R('x')))
      const m = nextMsg(ws)
      ws.send('{"type":"hello"}')
      assert.match(JSON.parse(await m).message, /first message must be/)
      ws.close()
      assert.equal((await fetch(`http://127.0.0.1:${port}/signal/abcdef123`)).status, 404)
    } finally { await s.close() }
  })

  test('close() drops every room socket (shutdown does not hang)', async () => {
    const { s, url } = await start()
    const w = await connect(url(R('cl')))
    const c = closed(w)
    await s.close()
    await c
  })
})
