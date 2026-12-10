/**
 * Room relay: `ws(s)://<host>/signal/<room>` puts the socket in <room>; every text message a member sends is
 * forwarded verbatim to every OTHER member. Nothing is parsed, inspected, logged or stored; a room exists only
 * while it has members, so a late joiner receives nothing from before.
 *
 * Wire-compatible with the peer-link relay of an in-browser container app, which names the room from a share code (PBKDF2) and
 * encrypts every message end to end (AES-GCM, a key from the same code): the server sees an opaque room id,
 * ciphertext sizes and timing, never a pod id, an SDP or a candidate. Unlike the pod-id protocol of index.mjs,
 * nothing here registers an identity or tells anyone who else is connected.
 *
 * Limits and refusals are that relay's, so a client behaves the same against either server:
 *   - room name `[A-Za-z0-9_-]{6,64}`, else 404; an Origin not in ORIGINS (when it is set) 403
 *   - a text message over 64 KiB closes 1009, a binary one 1003
 *   - 16 members per room, 1024 rooms, 120 new sockets a minute, 32 sockets and 8 distinct rooms per client
 *     address: 429 before the upgrade
 *   - 30 messages a second per socket with a burst of 60: closes 1008
 *   - a receiver with more than 1 MiB unsent is skipped for that message (counted as dropped)
 *   - a 30 s ping sweep drops dead sockets; a socket that sends nothing for 10 minutes is closed 1001 (pings do
 *     not count)
 */
import { WebSocketServer } from 'ws'
import { clientIp } from './limits.mjs'

export const ROOM_PREFIX = '/signal/'
const ROOM = /^[A-Za-z0-9_-]{6,64}$/

export const ROOM_DEFAULTS = Object.freeze({
  maxMessageBytes: 64 * 1024,
  maxMembers: 16,
  maxRooms: 1024,
  msgsPerSecond: 30,
  burst: 60,
  connectsPerMinutePerIp: 120,
  pingMs: 30_000,
  maxBuffered: 1024 * 1024,
  maxSocketsPerIp: 32,
  maxRoomsPerIp: 8,
  idleMs: 10 * 60_000,
})

/** Whether a request path is one of this relay's (`/signal/...`), so the HTTP side can answer 426 to a plain request. */
export function isRoomPath(pathname) {
  return typeof pathname === 'string' && pathname.startsWith(ROOM_PREFIX)
}

/**
 * @param {object} [o]
 * @param {(origin: string | undefined) => boolean} [o.originAllowed] the server's Origin rule (default: every origin)
 * @param {boolean} [o.trustProxy] take the client address from Fly-Client-IP / X-Forwarded-For
 * @returns {{ upgrade(req, socket, head): boolean, stats(): { rooms: number, members: number, messages: number, dropped: number }, close(): void }}
 *   `upgrade` returns false for a path that is not the relay's, so the caller can hand the request on.
 */
export function createRoomRelay(o = {}) {
  const cfg = { ...ROOM_DEFAULTS }
  for (const k of Object.keys(ROOM_DEFAULTS)) if (Number.isSafeInteger(o[k]) && o[k] > 0) cfg[k] = o[k]
  const originAllowed = o.originAllowed ?? (() => true)
  const trustProxy = Boolean(o.trustProxy)
  const wss = new WebSocketServer({ noServer: true, maxPayload: cfg.maxMessageBytes, perMessageDeflate: false })
  /** @type {Map<string, Set<import('ws').WebSocket>>} */
  const rooms = new Map()
  /** @type {Map<string, number[]>} client address -> recent connect times */
  const connects = new Map()
  /** @type {Map<string, Map<string, number>>} client address -> room -> sockets */
  const byIp = new Map()
  let messages = 0, dropped = 0

  const sweep = setInterval(() => {
    for (const set of rooms.values()) for (const ws of set) {
      if (ws.isAlive === false) { ws.terminate(); continue }
      if (Date.now() - (ws.lastMessage ?? 0) > cfg.idleMs) { ws.close(1001, 'idle'); setTimeout(() => ws.terminate(), 1000).unref?.(); continue }
      ws.isAlive = false
      try { ws.ping() } catch { /* closing */ }
    }
    const cutoff = Date.now() - 60_000
    for (const [ip, ts] of connects) { const keep = ts.filter((t) => t > cutoff); if (keep.length) connects.set(ip, keep); else connects.delete(ip) }
  }, cfg.pingMs)
  sweep.unref?.()

  function refuse(socket, status, text) {
    socket.end(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
  }

  function upgrade(req, socket, head) {
    let pathname
    try { pathname = new URL(req.url ?? '/', 'http://x').pathname } catch { return false }
    if (!isRoomPath(pathname)) return false
    const room = pathname.slice(ROOM_PREFIX.length)
    if (!ROOM.test(room)) { refuse(socket, 404, 'Not Found'); return true }
    if (!originAllowed(req.headers.origin)) { refuse(socket, 403, 'Forbidden'); return true }

    const ip = clientIp(req, trustProxy)
    const now = Date.now()
    const recent = (connects.get(ip) ?? []).filter((t) => t > now - 60_000)
    if (recent.length >= cfg.connectsPerMinutePerIp) { refuse(socket, 429, 'Too Many Requests'); return true }
    recent.push(now)
    connects.set(ip, recent)

    const members = rooms.get(room)
    if (members ? members.size >= cfg.maxMembers : rooms.size >= cfg.maxRooms) { refuse(socket, 429, 'Too Many Requests'); return true }

    const mine = byIp.get(ip) ?? new Map()
    const mineSockets = [...mine.values()].reduce((a, b) => a + b, 0)
    if (mineSockets >= cfg.maxSocketsPerIp || (!mine.has(room) && mine.size >= cfg.maxRoomsPerIp)) { refuse(socket, 429, 'Too Many Requests'); return true }
    mine.set(room, (mine.get(room) ?? 0) + 1)
    byIp.set(ip, mine)
    socket.once('close', () => {
      const m = byIp.get(ip)
      if (!m) return
      const n = (m.get(room) ?? 1) - 1
      if (n <= 0) m.delete(room); else m.set(room, n)
      if (!m.size) byIp.delete(ip)
    })

    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.lastMessage = Date.now()
      let set = rooms.get(room)
      if (!set) { set = new Set(); rooms.set(room, set) }
      set.add(ws)
      ws.isAlive = true
      ws.on('pong', () => { ws.isAlive = true })
      let tokens = cfg.burst, last = Date.now()
      ws.on('message', (data, isBinary) => {
        ws.isAlive = true
        ws.lastMessage = Date.now()
        if (isBinary) { ws.close(1003, 'text only'); return }
        const t = Date.now()
        tokens = Math.min(cfg.burst, tokens + ((t - last) / 1000) * cfg.msgsPerSecond)
        last = t
        if (tokens < 1) { ws.close(1008, 'rate limit'); return }
        tokens -= 1
        messages++
        const text = data.toString('utf8')
        for (const other of set) {
          if (other === ws || other.readyState !== 1) continue
          if (other.bufferedAmount > cfg.maxBuffered) { dropped++; continue }
          other.send(text)
        }
      })
      let left = false
      const leave = () => {
        if (left) return
        left = true
        set.delete(ws)
        if (set.size === 0 && rooms.get(room) === set) rooms.delete(room)
      }
      ws.on('close', leave)
      ws.on('error', () => { leave(); ws.terminate() })
    })
    return true
  }

  return {
    upgrade,
    stats: () => ({ rooms: rooms.size, members: [...rooms.values()].reduce((n, s) => n + s.size, 0), messages, dropped }),
    close() {
      clearInterval(sweep)
      byIp.clear()
      for (const set of rooms.values()) for (const ws of set) ws.terminate()
      rooms.clear()
      wss.close()
    },
  }
}
