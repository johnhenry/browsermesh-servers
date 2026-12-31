/**
 * BrowserMesh WebSocket Signaling Server
 *
 * Pods register with a pod id, then exchange offers/answers/ICE candidates
 * through the server. The server forwards; it never interprets the payload.
 *
 * Two registration modes (AUTH_MODE):
 *
 *   open (default)  — any pod id is accepted. Nothing proves who a client is,
 *                     so every peer is stamped `verified: false` (in
 *                     `registered`, `peers`, `peer-joined`, and `sourceVerified`
 *                     on every forwarded message) and clients can tell.
 *   authenticated   — protocol 2, see auth.mjs. A pod id must be the hash of
 *                     the Ed25519 key the client proves it holds, by signing a
 *                     single-use server nonce together with the id, the
 *                     server's origin and a purpose. Peers are stamped
 *                     `verified: true`. A client that does not speak protocol 2
 *                     is refused with `code: 'protocol-unsupported'`.
 *
 * Protocol:
 *   1. Client connects via WebSocket. (authenticated: server sends
 *      { type: 'challenge', protocol: 2, purpose, origin, nonce, ttlMs })
 *   2. Client sends: { type: 'register', podId } (authenticated: plus
 *      protocol: 2, pubKey, nonce, signature)
 *   3. Server confirms: { type: 'registered', podId, mode, verified }
 *   4. Server sends the new peer { type: 'peers', peers: [...], verified } and
 *      tells the others { type: 'peer-joined', podId, verified }
 *      (PEER_DISCOVERY=none turns these, and peer-left, off)
 *   5. Client sends signaling messages:
 *        { type: 'offer'|'answer'|'ice-candidate'|'signal', target: '<podId>', ...payload }
 *   6. Server forwards to target with `source`, `from`, `sourceVerified` and `sourceSession`
 *      set by the server (whatever the sender put there is overwritten). `sourceSession` is a
 *      random id of the connection that the message came on: a page that was reloaded has another one
 *   7. When a pod's last connection closes, server tells the others { type: 'peer-left', podId }
 *      (as soon as the closing handshake is done, not only when the TCP connection has ended)
 *   8. When any connection closes, the pods that exchanged messages with it in the last minute (both
 *      ways) are told { type: 'peer-gone', podId, session }, also with PEER_DISCOVERY=none. The page may
 *      live on and only have lost its connection to this server: it is a hint, and no more
 *
 * HTTP endpoints:
 *   GET /health      → { status: 'ok', peers: N }
 *   GET /ice-servers  → ICE server configuration array. With TURN_SECRET and
 *                       TURN_URLS set it carries time-limited TURN
 *                       credentials, and those go only to a caller that sends
 *                       `Authorization: Bearer <ICE_API_TOKEN>` (a same-origin
 *                       claim is made of request headers any client can send:
 *                       it gets the STUN part only, unless
 *                       ICE_ALLOW_SAME_ORIGIN_TURN=1). Without TURN credentials
 *                       a same-origin caller is answered as well. Rate limited
 *                       per address.
 *
 * Env vars:
 *   PORT        — listen port (default 8787)
 *   ORIGINS     — comma-separated allowed origins for WebSocket upgrades (empty =
 *                 allow all) and for CORS (granted only to an exactly listed origin)
 *   AUTH_MODE   — 'open' (default) | 'authenticated'; anything else is an error
 *   PUBLIC_ORIGIN — authenticated mode: this server's own ws:// or wss:// origin
 *                 (what clients sign); required there
 *   AUTH_NONCE_TTL_MS — lifetime of a challenge (default 30000)
 *   PEER_DISCOVERY — 'all' (default) | 'none': whether peers learn the other pod ids
 *   ICE_SERVERS, STUN_URLS, ALLOW_PUBLIC_STUN, TURN_URLS, TURN_SECRET,
 *   TURN_TTL_SECONDS — see stun-turn.mjs
 *   MAX_CONNECTIONS       — max concurrent WebSocket connections (default 1024)
 *   MAX_CONNECTIONS_PER_POD — authenticated mode: connections one verified pod id may hold (1-16,
 *                           default 2); one more replaces the oldest, which is sent
 *                           { type: 'error', code: 'replaced', reconnect: false } and closed 4409
 *                           'replaced' (open mode: a second connection for an id is refused)
 *   OPEN_MODE_HANDOVER_MS — open mode: how long a registration for an id that is taken waits for the
 *                           connection that holds it to close, before it is refused (default 1000, 0 = refuse at once).
 *                           An id whose connection is already closing is given out without a wait
 *   MAX_CONNECTIONS_PER_IP — max concurrent connections per client address (default 100)
 *   MAX_CONNECTS_PER_MINUTE_PER_IP — new connections per client address per minute (default 120)
 *   MAX_MESSAGES_PER_MINUTE — per-connection message limit (default 300)
 *   MAX_BUFFERED_BYTES    — a receiver with more than this unsent is dropped (default 1 MiB)
 *   IDLE_TIMEOUT_MS       — close a registered connection that sent nothing for this long (default 0 = off)
 *   ICE_API_TOKEN         — Bearer token; required to start when TURN_SECRET and TURN_URLS are set
 *                           (unless ICE_ALLOW_SAME_ORIGIN_TURN=1)
 *   ICE_ALLOW_SAME_ORIGIN_TURN — set to 1 to let a same-origin caller (decided from request
 *                           headers, so any non-browser client can claim it) have TURN credentials (default off)
 *   ICE_RATE_LIMIT_PER_MINUTE — /ice-servers requests per client address (default 30)
 *   TRUST_PROXY           — set to 1 behind a proxy that sets Fly-Client-IP / X-Forwarded-For
 *   SIGNAL_ROOMS          — 'off' (or 0, false, no) turns off the room relay at /signal/<room> (default on; see rooms.mjs)
 *
 * Room relay (rooms.mjs): `ws(s)://<host>/signal/<room>` beside the pod-id protocol. Clients that share a
 * secret meet in a room named from it and encrypt end to end; the server forwards every text message to the
 * other members of the room and learns no pod id. ORIGINS and TRUST_PROXY apply to it as well; its other
 * limits are its own (rooms.mjs).
 */

import http from 'node:http'
import { fileURLToPath } from 'node:url'
import { randomBytes } from 'node:crypto'
import { WebSocketServer } from 'ws'
import { getIceServers, assertIceConfig, turnCredentialsConfigured } from './stun-turn.mjs'
import { RateLimiter, safeEqual, clientIp, envFlag } from './limits.mjs'
import { PROTOCOL_VERSION, REGISTER_PURPOSE, verifyRegistration } from './auth.mjs'
import { createRoomRelay, isRoomPath } from './rooms.mjs'

// ─── Helpers ──────────────────────────────────────────────────────────

const MAX_MESSAGE_BYTES = 64 * 1024
const PRE_REGISTRATION_MESSAGE_LIMIT = 8
const DEFAULT_CONNECTIONS_PER_POD = 2
const MAX_CONNECTIONS_PER_POD_LIMIT = 16
const DEFAULT_HANDOVER_MS = 1000
const MAX_HANDOVER_MS = 5000
/** What a client may send while its registration waits; it is handled after that. */
const MAX_HELD_BYTES = 4 * MAX_MESSAGE_BYTES

/** Close code and `code` of the error sent to a connection pushed out by a newer one of the same pod. */
const REPLACED_CLOSE_CODE = 4409
const REPLACED_CODE = 'replaced'

function send(ws, data) {
  if (ws.readyState === 1 /* OPEN */) {
    ws.send(JSON.stringify(data))
  }
}

function parseOrigins(raw) {
  if (!raw) return null
  return raw.split(',').map(o => o.trim()).filter(Boolean)
}

function originAllowed(origin, allowedOrigins) {
  if (!allowedOrigins) return true
  if (!origin) return false
  return allowedOrigins.includes(origin)
}

/** A short, printable form of something a client sent, for echoing back. */
function brief(v) {
  return typeof v === 'string' ? JSON.stringify(v.slice(0, 64)) : typeof v
}

/** MAX_CONNECTIONS_PER_POD: a whole number from 1 to 16 (default 2), or throw. */
function parseMaxConnectionsPerPod(raw) {
  if (raw === undefined) return DEFAULT_CONNECTIONS_PER_POD
  const n = Number(raw)
  if (String(raw).trim() === '' || !Number.isInteger(n) || n < 1 || n > MAX_CONNECTIONS_PER_POD_LIMIT) {
    throw new Error(`MAX_CONNECTIONS_PER_POD must be a whole number from 1 to ${MAX_CONNECTIONS_PER_POD_LIMIT} (got ${brief(raw)})`)
  }
  return n
}

/** OPEN_MODE_HANDOVER_MS: a whole number from 0 to 5000 (default 1000), or throw. */
function parseHandoverMs(raw) {
  if (raw === undefined) return DEFAULT_HANDOVER_MS
  const n = Number(raw)
  if (String(raw).trim() === '' || !Number.isInteger(n) || n < 0 || n > MAX_HANDOVER_MS) {
    throw new Error(`OPEN_MODE_HANDOVER_MS must be a whole number from 0 to ${MAX_HANDOVER_MS} (got ${brief(raw)})`)
  }
  return n
}

/** Normalise PUBLIC_ORIGIN to a ws:// or wss:// origin, or throw. */
function parsePublicOrigin(raw) {
  let u
  try { u = new URL(String(raw)) } catch { u = null }
  if (!u || (u.protocol !== 'ws:' && u.protocol !== 'wss:') || u.username || u.password) {
    throw new Error('PUBLIC_ORIGIN must be this server\'s ws:// or wss:// origin, for example wss://signal.example.org')
  }
  return u.origin
}

// ─── Signaling message types that get forwarded ──────────────────────

const FORWARDABLE = new Set(['offer', 'answer', 'ice-candidate', 'signal'])

/** Who is told that a connection has closed: the pods that it sent a message to and got one from, both within this time. */
const EXCHANGED_MS = 60_000
/** For how many pods a connection remembers that. */
const MAX_EXCHANGES = 64

// ─── Server factory ──────────────────────────────────────────────────

/**
 * Create and return the HTTP + WebSocket signaling server.
 *
 * @param {object} [opts]
 * @param {number} [opts.port]       — listen port (default from env or 8787)
 * @param {string} [opts.origins]    — comma-separated allowed origins
 * @param {string} [opts.authMode]   — 'open' | 'authenticated'
 * @param {object} [opts.env]        — environment overrides
 * @param {() => number} [opts.now]  — clock (ms), for tests
 * @returns {{ server: http.Server, wss: WebSocketServer, peerCount: number, listPeers: () => string[], listen: (port?: number, host?: string) => Promise<number>, close: () => Promise<void> }}
 */
export function createServer(opts = {}) {
  const env = opts.env ?? process.env
  const now = opts.now ?? Date.now
  const port = opts.port ?? (Number(env.PORT) || 8787)
  const allowedOrigins = parseOrigins(opts.origins ?? env.ORIGINS)
  const authMode = opts.authMode ?? env.AUTH_MODE ?? 'open'
  if (authMode !== 'open' && authMode !== 'authenticated') {
    throw new Error(`AUTH_MODE must be "open" or "authenticated" (got ${brief(authMode)})`)
  }
  const authenticated = authMode === 'authenticated'
  const publicOrigin = authenticated ? parsePublicOrigin(opts.publicOrigin ?? env.PUBLIC_ORIGIN) : null
  const nonceTtlMs = Number(env.AUTH_NONCE_TTL_MS) > 0 ? Number(env.AUTH_NONCE_TTL_MS) : 30_000
  const peerDiscovery = env.PEER_DISCOVERY ?? 'all'
  if (peerDiscovery !== 'all' && peerDiscovery !== 'none') {
    throw new Error(`PEER_DISCOVERY must be "all" or "none" (got ${brief(peerDiscovery)})`)
  }
  const announcePeers = peerDiscovery === 'all'
  assertIceConfig(env) // fail at startup on an unusable TURN_SECRET
  const trustProxy = envFlag(env.TRUST_PROXY)
  const iceRateLimiter = new RateLimiter({
    limit: Number(env.ICE_RATE_LIMIT_PER_MINUTE) || 30,
    windowMs: 60_000,
    now,
  })
  const maxConnections = opts.maxConnections ?? (Number(env.MAX_CONNECTIONS) || 1024)
  const maxConnectionsPerIp = opts.maxConnectionsPerIp ?? (Number(env.MAX_CONNECTIONS_PER_IP) || 100)
  const connectRateLimiter = new RateLimiter({
    limit: opts.maxConnectsPerMinutePerIp ?? (Number(env.MAX_CONNECTS_PER_MINUTE_PER_IP) || 120),
    windowMs: 60_000,
    now,
  })
  const maxMessagesPerMinute = opts.maxMessagesPerMinute ?? (Number(env.MAX_MESSAGES_PER_MINUTE) || 300)
  const maxBufferedBytes = opts.maxBufferedBytes ?? (Number(env.MAX_BUFFERED_BYTES) || 1024 * 1024)
  const idleTimeoutMs = opts.idleTimeoutMs ?? (Number(env.IDLE_TIMEOUT_MS) || 0)
  const iceApiToken = env.ICE_API_TOKEN ?? null
  const maxConnectionsPerPod = parseMaxConnectionsPerPod(env.MAX_CONNECTIONS_PER_POD)
  const handoverMs = parseHandoverMs(env.OPEN_MODE_HANDOVER_MS)
  const iceSameOriginTurn = envFlag(env.ICE_ALLOW_SAME_ORIGIN_TURN)
  const turnConfigured = turnCredentialsConfigured(env)
  const roomsOff = opts.rooms === false || (typeof env.SIGNAL_ROOMS === 'string' && /^(0|false|no|off)$/i.test(env.SIGNAL_ROOMS.trim()))
  const roomRelay = roomsOff ? null : createRoomRelay({
    ...(typeof opts.rooms === 'object' && opts.rooms ? opts.rooms : {}),
    originAllowed: (origin) => originAllowed(origin, allowedOrigins),
    trustProxy,
  })
  // Time-limited TURN credentials are only handed to a caller that holds the
  // token (or, if the operator says so explicitly, to a same-origin caller),
  // so with TURN configured one of the two must exist.
  if (turnConfigured && !iceApiToken && !iceSameOriginTurn) {
    throw new Error(
      'ICE_API_TOKEN is required to hand out TURN credentials: a token is required when TURN_SECRET and TURN_URLS are set '
      + '(set ICE_API_TOKEN, or ICE_ALLOW_SAME_ORIGIN_TURN=1 to let same-origin callers have them without one)',
    )
  }

  /**
   * podId → its connections, oldest first. Open mode never holds more than one
   * per id; authenticated mode up to `maxConnectionsPerPod`. Messages for the
   * pod go to the newest.
   * @type {Map<string, import('ws').WebSocket[]>}
   */
  const peers = new Map()

  /** @type {Map<string, number>} client address → open connections */
  const connectionsByIp = new Map()

  // ── HTTP server ──────────────────────────────────────────────────

  /**
   * CORS headers for a request: the request's Origin is reflected only when it
   * is exactly one of the configured ORIGINS (never a wildcard), and the
   * response then varies by Origin.
   */
  function corsHeaders(req) {
    const origin = req.headers.origin
    const headers = { Vary: 'Origin' }
    if (origin && allowedOrigins && allowedOrigins.includes(origin)) {
      headers['Access-Control-Allow-Origin'] = origin
    }
    return headers
  }

  /** True when the caller is the page this server itself serves (same origin). */
  function isSameOrigin(req) {
    if (req.headers['sec-fetch-site'] === 'same-origin') return true
    const origin = req.headers.origin
    const host = req.headers.host
    if (!origin || !host) return false
    try {
      return new URL(origin).host === host
    } catch {
      return false
    }
  }

  /** Bearer token check, constant time. */
  function hasValidToken(req) {
    if (!iceApiToken) return false
    const auth = req.headers.authorization
    if (typeof auth !== 'string' || !auth.startsWith('Bearer ')) return false
    return safeEqual(auth.slice(7), iceApiToken)
  }

  const server = http.createServer((req, res) => {
    let pathname
    try {
      pathname = new URL(req.url, 'http://localhost').pathname
    } catch {
      res.writeHead(400)
      return res.end()
    }

    // CORS preflight
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        ...corsHeaders(req),
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        'Access-Control-Max-Age': '600',
      })
      return res.end()
    }

    const headers = {
      'Content-Type': 'application/json',
      ...corsHeaders(req),
    }

    if (req.method === 'GET' && pathname === '/health') {
      res.writeHead(200, headers)
      return res.end(JSON.stringify({ status: 'ok', peers: peers.size }))
    }

    // /signal/<room> only speaks WebSocket: a plain request is told so rather than 404.
    if (roomRelay && isRoomPath(pathname)) {
      res.writeHead(426, { ...corsHeaders(req), 'Content-Type': 'text/plain; charset=utf-8', Connection: 'Upgrade', Upgrade: 'websocket' })
      return res.end('Upgrade Required: /signal/<room> is a WebSocket room relay\n')
    }

    if (req.method === 'GET' && pathname === '/ice-servers') {
      headers['Cache-Control'] = 'no-store'

      // Rate limit first, so failed attempts cost the caller too.
      const rl = iceRateLimiter.hit(clientIp(req, trustProxy))
      if (!rl.ok) {
        res.writeHead(429, { ...headers, 'Retry-After': String(Math.ceil(rl.retryAfterMs / 1000)) })
        return res.end(JSON.stringify({ error: 'rate limit exceeded' }))
      }

      // The token is what protects TURN credentials. A same-origin claim is
      // built from request headers that any non-browser client can send, so
      // it is only a convenience for the page this server serves: it gets
      // the full answer when no TURN credentials are involved (or the
      // operator opted in), otherwise only the plain STUN part.
      let servers
      if (hasValidToken(req)) {
        servers = getIceServers(env)
      } else if (isSameOrigin(req)) {
        servers = turnConfigured && !iceSameOriginTurn
          ? getIceServers(env, Date.now(), { stunOnly: true })
          : getIceServers(env)
        if (turnConfigured && !iceSameOriginTurn && servers.length === 0) servers = null
      } else {
        servers = null
      }
      if (servers === null) {
        res.writeHead(401, headers)
        return res.end(JSON.stringify({ error: 'unauthorized' }))
      }

      res.writeHead(200, headers)
      return res.end(JSON.stringify(servers))
    }

    res.writeHead(404, headers)
    res.end(JSON.stringify({ error: 'not found' }))
  })

  // ── WebSocket server ─────────────────────────────────────────────

  // maxPayload is enforced by ws on the frame header, before any of the
  // message is buffered or parsed.
  const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_MESSAGE_BYTES })

  // /signal/<room> goes to the room relay; every other upgrade is the pod-id protocol, as before.
  server.on('upgrade', (req, socket, head) => {
    if (roomRelay && roomRelay.upgrade(req, socket, head)) return
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req))
  })

  /**
   * Send to a peer; a receiver that has fallen too far behind is dropped
   * rather than letting its queue grow.
   * @returns {boolean} whether the message was handed to the socket
   */
  function sendToPeer(ws, data) {
    if (ws.readyState !== 1) return false
    if (ws.bufferedAmount > maxBufferedBytes) {
      ws.close(4413, 'receiver too slow')
      setImmediate(() => ws.terminate())
      return false
    }
    ws.send(JSON.stringify(data))
    return true
  }

  /** @param {'sent'|'got'} way */
  function noteExchange(ws, other, way) {
    const { exchanges } = ws
    const known = exchanges.get(other) ?? {}
    exchanges.delete(other) // so that the latest are last
    exchanges.set(other, { ...known, [way]: now() })
    if (exchanges.size <= MAX_EXCHANGES) return
    // First one that never got an answer, so that many strangers do not push out a pod that this one talks to.
    const oneSided = exchanges.entries().find(([, { sent, got }]) => sent === undefined || got === undefined)?.[0]
    exchanges.delete(oneSided ?? exchanges.keys().next().value)
  }

  function broadcast(data, exclude) {
    if (!announcePeers) return
    for (const [, conns] of peers) {
      const ws = conns[conns.length - 1]
      if (ws !== exclude) sendToPeer(ws, data)
    }
  }

  wss.on('connection', (ws, req) => {
    const ip = clientIp(req, trustProxy)

    const origin = req.headers.origin
    if (!originAllowed(origin, allowedOrigins)) {
      send(ws, { type: 'error', message: 'origin not allowed' })
      ws.close(4403, 'origin not allowed')
      return
    }

    if (wss.clients.size > maxConnections) {
      send(ws, { type: 'error', message: 'server at capacity' })
      ws.close(4503, 'too many connections')
      return
    }

    if ((connectionsByIp.get(ip) ?? 0) >= maxConnectionsPerIp || !connectRateLimiter.hit(ip).ok) {
      send(ws, { type: 'error', message: 'too many connections from this address' })
      ws.close(4429, 'too many connections from this address')
      return
    }
    connectionsByIp.set(ip, (connectionsByIp.get(ip) ?? 0) + 1)

    ws.isAlive = true
    ws.on('pong', () => { ws.isAlive = true })
    const heartbeat = setInterval(() => {
      if (!ws.isAlive) { ws.terminate(); return }
      ws.isAlive = false
      ws.ping()
    }, 30_000)

    let registered = false
    let podId = null
    let preRegistrationMessages = 0
    /** While a registration waits: the message it came in, and those that came after it. @type {{ by: object, list: Buffer[], bytes: number }|null} */
    let held = null
    const messageLimiter = new RateLimiter({ limit: maxMessagesPerMinute, windowMs: 60_000, maxKeys: 1, now })

    // Clients must register within 10 seconds
    const registrationTimeout = setTimeout(() => {
      if (!registered) {
        send(ws, { type: 'error', message: 'registration timeout' })
        ws.close(4408, 'registration timeout')
      }
    }, 10_000)

    // Registered connections that go silent are closed when IDLE_TIMEOUT_MS is set.
    let idleTimer = null
    function touch() {
      if (!idleTimeoutMs || !registered) return
      clearTimeout(idleTimer)
      idleTimer = setTimeout(() => {
        send(ws, { type: 'error', message: 'idle timeout' })
        ws.close(4408, 'idle timeout')
      }, idleTimeoutMs)
    }

    // Authenticated mode: one challenge per connection, usable once.
    let challenge = null
    if (authenticated) {
      challenge = { nonce: randomBytes(16).toString('base64url'), issuedAt: now(), used: false }
      send(ws, {
        type: 'challenge',
        protocol: PROTOCOL_VERSION,
        purpose: REGISTER_PURPOSE,
        origin: publicOrigin,
        nonce: challenge.nonce,
        ttlMs: nonceTtlMs,
      })
    }

    /** Refuse an authentication attempt and end the connection. */
    function refuse(code, message, closeCode = 4401, extra = {}) {
      clearTimeout(registrationTimeout)
      send(ws, { type: 'error', code, message, ...extra })
      ws.close(closeCode, code)
    }

    // This connection gives its pod id free, once: when it closes, or earlier when the closing handshake is done or
    // a new connection wants the id of one that is closing. Whoever waits for `ws.gone` finds the id free.
    let left = false
    /** Random, so it says nothing but whether two messages came on the same connection. */
    ws.session = randomBytes(12).toString('base64url')
    /** By pod: when this connection last sent it a message, and last got one from it. @type {Map<string, { sent?: number, got?: number }>} */
    ws.exchanges = new Map()
    let resolveGone
    ws.gone = new Promise((resolve) => { resolveGone = resolve })
    ws.leave = () => {
      if (left) return
      left = true
      // A connection that was replaced is already gone from the list. The pod
      // is released when its last connection is.
      const conns = peers.get(podId)
      const i = conns ? conns.indexOf(ws) : -1
      if (i >= 0) {
        conns.splice(i, 1)
        if (conns.length === 0) {
          peers.delete(podId)

          // Notify remaining peers
          broadcast({ type: 'peer-left', podId })
        }
      }
      // Both ways: nobody learns when a pod goes that has never written to them.
      const since = now() - EXCHANGED_MS
      for (const [other, { sent, got }] of ws.exchanges) {
        const partner = sent >= since && got >= since ? peers.get(other)?.at(-1) : null
        if (partner && partner !== ws) sendToPeer(partner, { type: 'peer-gone', podId, session: ws.session })
      }
      ws.exchanges.clear()
      resolveGone()
    }
    // `ws` ends its side of the TCP connection when both close frames are through (or the client has ended its side):
    // nothing can come from this client any more. 'close' follows only when the client's side has ended too, and a
    // proxy can hold that back (Fly's does, for 5 s).
    req.socket.once('finish', ws.leave)

    /** Open mode: the connection that holds an id. One that is closing gets no more messages, so it has to give the id free. */
    function openHolder(id) {
      const holder = peers.get(id)?.[0]
      if (holder && holder.readyState !== 1) holder.leave()
      return peers.get(id)?.[0]
    }

    async function register(msg) {
      if (ws.readyState !== 1) return // closing, for example as it was refused: messages can still come until that is done
      if (typeof msg.podId !== 'string' || !msg.podId) {
        send(ws, { type: 'error', message: 'first message must be { type: "register", podId: string }' })
        return
      }

      if (msg.podId.length > 128) {
        send(ws, { type: 'error', message: 'podId must be 128 chars or fewer' })
        ws.close(4400, 'invalid podId')
        clearTimeout(registrationTimeout)
        return
      }

      if (authenticated) {
        // Old clients: no protocol 2 answer to the challenge.
        if (msg.protocol !== PROTOCOL_VERSION) {
          return refuse(
            'protocol-unsupported',
            `this server requires protocol ${PROTOCOL_VERSION}: answer the "challenge" message with { type: "register", protocol: ${PROTOCOL_VERSION}, podId, pubKey, nonce, signature }`,
            4426,
            { required: PROTOCOL_VERSION },
          )
        }
        // The challenge is spent by the first attempt, right or wrong.
        if (challenge.used) return refuse('bad-nonce', 'challenge already used')
        challenge.used = true
        if (typeof msg.nonce !== 'string' || !safeEqual(msg.nonce, challenge.nonce)) {
          return refuse('bad-nonce', 'nonce does not match the challenge issued on this connection')
        }
        if (now() - challenge.issuedAt > nonceTtlMs) {
          return refuse('challenge-expired', 'challenge expired; reconnect and try again')
        }
        const result = await verifyRegistration({
          podId: msg.podId,
          pubKey: msg.pubKey,
          signature: msg.signature,
          nonce: challenge.nonce,
          origin: publicOrigin,
        })
        if (!result.ok) return refuse(result.code, result.message)
        if (ws.readyState !== 1) return // went away while verifying
      }

      // Open mode: a page that is reloaded connects again, and its new connection can be faster than the close of the
      // old one. Give that close a moment to arrive. A connection that stays open keeps its id. If another waiting
      // connection was faster, go on waiting for that one: of several quick reloads the last is the page that stays.
      if (!authenticated && openHolder(msg.podId) && handoverMs > 0) {
        held = { by: msg, list: [], bytes: 0 }
        let timer
        let over = false
        const deadline = new Promise((resolve) => { timer = setTimeout(() => { over = true; resolve() }, handoverMs) })
        let holder
        // No await between the last look and taking the id below: only one of those that wait can find it free.
        while ((holder = openHolder(msg.podId)) && !over && ws.readyState === 1) {
          await Promise.race([holder.gone, ws.gone, deadline])
        }
        clearTimeout(timer)
        if (ws.readyState !== 1) return // went away, or ran out of time, while it waited
      }
      const existing = peers.get(msg.podId)
      if (existing) {
        if (!authenticated) {
          send(ws, { type: 'error', message: 'podId already registered' })
          ws.close(4409, 'podId already registered')
          clearTimeout(registrationTimeout)
          return
        }
        // Authenticated: the id is the hash of a key this client just proved
        // it holds, so this is the same pod: either reconnecting (its stale
        // connection is still listed) or holding a second connection on
        // purpose. Up to MAX_CONNECTIONS_PER_POD are kept; past that the
        // oldest is replaced, and told so in a way a client can act on.
        while (existing.length >= maxConnectionsPerPod) {
          const old = existing.shift()
          send(old, {
            type: 'error',
            code: REPLACED_CODE,
            reconnect: false,
            message: 'replaced by a newer connection of the same pod; do not reconnect automatically',
          })
          old.close(REPLACED_CLOSE_CODE, REPLACED_CODE)
        }
      }

      podId = msg.podId
      registered = true
      clearTimeout(registrationTimeout)
      touch()

      if (existing) existing.push(ws)
      else peers.set(podId, [ws])

      // Confirm registration
      send(ws, { type: 'registered', podId, mode: authMode, verified: authenticated })

      // Send full peer list to the new peer; notify others of join
      if (announcePeers) {
        send(ws, { type: 'peers', peers: [...peers.keys()], verified: authenticated })
        if (!existing) broadcast({ type: 'peer-joined', podId, verified: authenticated }, ws)
      }
    }

    ws.on('message', async (raw) => {
      if (left) return // the id is given free: nothing more is sent in its name
      if (held) {
        held.bytes += raw.length
        if (held.bytes > MAX_HELD_BYTES || held.list.length >= maxMessagesPerMinute) {
          held.list = []
          ws.close(4429, 'too many messages before registration')
        } else held.list.push(raw)
        return
      }
      await handle(raw)
    })

    async function handle(raw) {
      let msg
      try {
        msg = JSON.parse(raw.toString())
      } catch {
        send(ws, { type: 'error', message: 'invalid JSON' })
        return
      }
      if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
        send(ws, { type: 'error', message: 'messages must be JSON objects' })
        return
      }

      // ── Registration ─────────────────────────────────────────────
      if (!registered) {
        if (++preRegistrationMessages > PRE_REGISTRATION_MESSAGE_LIMIT) {
          ws.close(4429, 'too many messages before registration')
          return
        }
        if (msg.type !== 'register') {
          send(ws, { type: 'error', message: 'first message must be { type: "register", podId: string }' })
          return
        }
        try {
          await register(msg)
        } catch {
          // Never let a handler error escape: it would take the process down.
          send(ws, { type: 'error', message: 'registration failed' })
          ws.close(1011, 'internal error')
        }
        if (held?.by === msg) {
          while (held.list.length && ws.readyState === 1) await handle(held.list.shift())
          held = null
        }
        return
      }

      touch()

      // Every message counts, not only forwarded ones.
      const rl = messageLimiter.hit('c')
      if (!rl.ok) {
        send(ws, { type: 'error', message: 'rate limit exceeded' })
        return
      }

      // ── Forwarding ───────────────────────────────────────────────
      if (FORWARDABLE.has(msg.type)) {
        const { target, ...payload } = msg
        if (typeof target !== 'string' || !target) {
          send(ws, { type: 'error', message: 'forwarded messages require a "target" field' })
          return
        }

        const targetConns = peers.get(target)
        const targetWs = targetConns?.[targetConns.length - 1]
        if (!targetWs) {
          send(ws, { type: 'error', message: 'peer not found', target: target.slice(0, 128) })
          return
        }

        // Forward with source identification. The server decides who the
        // sender is and whether that was verified: whatever the sender put in
        // these fields is overwritten.
        const forwarded = { ...payload, source: podId, sourceVerified: authenticated, sourceSession: ws.session }
        if (Object.hasOwn(payload, 'from')) forwarded.from = podId
        if (!sendToPeer(targetWs, forwarded)) {
          send(ws, { type: 'error', message: 'peer is not accepting messages', target: target.slice(0, 128) })
        } else {
          noteExchange(ws, target, 'sent')
          noteExchange(targetWs, podId, 'got')
        }
        return
      }

      // ── Ping / keep-alive ────────────────────────────────────────
      if (msg.type === 'ping') {
        send(ws, { type: 'pong', timestamp: now() })
        return
      }

      send(ws, { type: 'error', message: `unknown message type: ${brief(msg.type)}` })
    }

    ws.on('close', () => {
      clearInterval(heartbeat)
      clearTimeout(registrationTimeout)
      clearTimeout(idleTimer)
      const n = (connectionsByIp.get(ip) ?? 1) - 1
      if (n > 0) connectionsByIp.set(ip, n)
      else connectionsByIp.delete(ip)
      ws.leave()
    })

    ws.on('error', () => {
      // Let 'close' handle cleanup
    })
  })

  // ── Public API ───────────────────────────────────────────────────

  /**
   * Start listening and return the assigned port.
   * Pass port 0 for an OS-assigned ephemeral port.
   *
   * @param {number} [listenPort]
   * @param {string} [host] — address to bind (default: every address, as before)
   * @returns {Promise<number>} — the actual port the server is listening on
   */
  function listen(listenPort, host) {
    const p = listenPort ?? port
    return new Promise((resolve, reject) => {
      const onError = (err) => reject(err)
      server.once('error', onError)
      const onListening = () => {
        server.removeListener('error', onError)
        const addr = server.address()
        resolve(typeof addr === 'object' ? addr.port : p)
      }
      if (host === undefined) server.listen(p, onListening)
      else server.listen(p, host, onListening)
    })
  }

  /**
   * Gracefully shut down the server.
   * @returns {Promise<void>}
   */
  function close() {
    return new Promise((resolve) => {
      // Close all WebSocket connections (registered + unregistered)
      for (const ws of wss.clients) {
        ws.terminate()
      }
      peers.clear()
      roomRelay?.close()

      wss.close(() => {
        server.close(() => resolve())
      })
    })
  }

  return { server, wss, rooms: roomRelay, get peerCount() { return peers.size }, listPeers: () => [...peers.keys()], listen, close }
}

// ─── Direct execution ────────────────────────────────────────────────

const isMain = process.argv[1] === fileURLToPath(import.meta.url)

if (isMain) {
  const instance = createServer()
  const port = await instance.listen()
  console.log(`[signaling] listening on port ${port}`)
  console.log(`[signaling] auth mode: ${process.env.AUTH_MODE ?? 'open'}`)
  if ((process.env.AUTH_MODE ?? 'open') === 'open') {
    console.log('[signaling] open mode: pod ids are not verified and peers are stamped unverified')
  }
  if (!process.env.ORIGINS) {
    console.log('[signaling] ORIGINS is not set: WebSocket connections are accepted from any origin')
  }
  console.log(`[signaling] health check: http://localhost:${port}/health`)

  const shutdown = async () => {
    console.log('\n[signaling] shutting down...')
    await instance.close()
    process.exitCode = 0
  }
  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)
}
