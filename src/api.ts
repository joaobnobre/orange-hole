import { isSource, listSources, refreshSource } from './blocklists'
import type { Env, Exchange, Transport } from './contracts'
import { DnsError, RCODE, errorResponse, isAnswerable, parseIp, truncateResponse } from './dns'
import { lookupQuery } from './dns'
import type { Trace } from './resolver'
import { answerAddresses, resolve } from './resolver'
import {
  accessByIp,
  accessByToken,
  clearHistory,
  expireHistory,
  getConfig,
  historyPage,
  deviceTotals,
  getIdentities,
  getStats,
  putConfig,
  record,
} from './store'
import type { Access } from './store'
import { ValidationError, canonicalIp, validateConfig, historyFilter, lookupFields } from './validation'

const DNS_MESSAGE = 'application/dns-message'
const MAX_QUERY_BYTES = 4096
const MAX_CONFIG_BYTES = 1024 * 1024
const MIN_ADMIN_TOKEN = 32
/** How long a newly added device or client may take to work in other isolates. Removals are immediate. */
const IDENTITIES_TTL = 10_000
/** How often a long-lived connection has its authorization checked again. */
const REAUTHORIZE_AFTER = 10_000

/** Lets stats be written after the answer is sent, when the caller can keep the Worker alive. */
type Background = Pick<ExecutionContext, 'waitUntil'>

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly headers: Record<string, string> = {},
  ) {
    super(message)
  }
}

/** Fixed one-minute window, per isolate: a brake on abuse, not an exact global quota. */
class Limiter {
  private readonly windows = new Map<string, { count: number; resetAt: number }>()
  constructor(private readonly max: number) {}

  private current(key: string) {
    const window = this.windows.get(key)
    return window && window.resetAt > Date.now() ? window : undefined
  }

  exceeded(key: string): boolean {
    return (this.current(key)?.count ?? 0) >= this.max
  }

  add(key: string): void {
    const window = this.current(key)
    if (window) {
      window.count++
      return
    }
    this.windows.delete(key)
    // Fixed windows are inserted in order of expiry.
    if (this.windows.size >= 4096) {
      const oldest = this.windows.keys().next()
      if (!oldest.done) {
        this.windows.delete(oldest.value)
      }
    }
    this.windows.set(key, { count: 1, resetAt: Date.now() + 60_000 })
  }
}

const queries = new Limiter(1200)
const adminFailures = new Limiter(20)

type Identities = Awaited<ReturnType<typeof getIdentities>>
const identityCache = new WeakMap<D1Database, { value: Identities; expiresAt: number }>()

async function identities(db: D1Database): Promise<Identities> {
  const cached = identityCache.get(db)
  if (cached && cached.expiresAt > Date.now()) {
    return cached.value
  }
  const value = await getIdentities(db)
  identityCache.set(db, { value, expiresAt: Date.now() + IDENTITIES_TTL })
  return value
}

async function sha256(value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

async function sameSecret(given: string, expected: string): Promise<boolean> {
  const [a, b] = await Promise.all([sha256(given), sha256(expected)])
  let difference = 0
  for (let i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i]
  }
  return difference === 0
}

function bearer(request: Request): string {
  return request.headers.get('Authorization')?.match(/^Bearer +(\S+)$/i)?.[1] ?? ''
}

function unauthorized(): HttpError {
  return new HttpError(401, 'Unauthorized', { 'WWW-Authenticate': 'Bearer' })
}

function tooManyRequests(): HttpError {
  return new HttpError(429, 'Too many requests', { 'Retry-After': '60' })
}

function json(value: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return Response.json(value, {
    status,
    headers: { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers },
  })
}

function requireType(request: Request, expected: string): void {
  const type = request.headers.get('Content-Type')?.split(';')[0]?.trim().toLowerCase()
  if (type !== expected) {
    throw new HttpError(415, `Content-Type must be ${expected}`)
  }
}

/** Counts bytes as they arrive, because Content-Length can be missing. */
async function readBody(request: Request, max: number): Promise<Uint8Array> {
  const chunks: Array<Uint8Array> = []
  let size = 0
  const reader = (request.body as ReadableStream<Uint8Array> | null)?.getReader()
  while (reader) {
    const { done, value } = await reader.read()
    if (done) {
      break
    }
    size += value.byteLength
    if (size > max) {
      await reader.cancel()
      throw new HttpError(413, 'Request body is too large')
    }
    chunks.push(value)
  }
  const body = new Uint8Array(size)
  let offset = 0
  for (const chunk of chunks) {
    body.set(chunk, offset)
    offset += chunk.byteLength
  }
  return body
}

function decodeQuery(encoded: string | null): Uint8Array {
  if (!encoded || !/^[A-Za-z0-9_-]+$/.test(encoded) || encoded.length % 4 === 1) {
    throw new HttpError(400, 'The dns parameter must be unpadded base64url')
  }
  if (encoded.length > Math.ceil((MAX_QUERY_BYTES * 4) / 3)) {
    throw new HttpError(414, 'DNS query is too large')
  }
  return Uint8Array.from(atob(encoded.replaceAll('-', '+').replaceAll('_', '/')), (char) =>
    char.charCodeAt(0),
  )
}

/** Returns null when the query is not valid DNS. */
async function answer(
  env: Env,
  access: Access,
  wire: Uint8Array,
  transport: Transport,
  background?: Background,
): Promise<Uint8Array | null> {
  let result
  try {
    result = await resolve(
      wire,
      access.profile,
      transport === 'udp' ? env.UDP_DOH?.getByName('resolver') : undefined,
      env.DB,
    )
  } catch (error) {
    if (!isAnswerable(wire)) {
      return null
    }
    return errorResponse(wire, error instanceof DnsError ? error.rcode : 2)
  }
  // Losing a count must not cost the client its answer.
  const recorded = record(env.DB, access, result, transport).catch(() => {})
  if (background) {
    background.waitUntil(recorded)
  } else {
    await recorded
  }
  // A UDP forwarding failure may be specific to the ingress path. TCP uses direct DoH.
  if (transport === 'udp' && result.decision === 'error' && (result.wire[3] & 15) === RCODE.SERVFAIL) {
    return truncateResponse(errorResponse(wire, RCODE.NOERROR), 0)
  }
  return result.wire
}

async function handleDoh(request: Request, url: URL, env: Env, background?: Background): Promise<Response> {
  if (request.method !== 'GET' && request.method !== 'POST') {
    throw new HttpError(405, 'Method not allowed', { Allow: 'GET, POST' })
  }
  const token = bearer(request)
  if (!/^[0-9a-f]{64}$/.test(token)) {
    throw unauthorized()
  }
  const tokenHash = hex(await sha256(token))
  if (!(await identities(env.DB)).tokens.has(tokenHash)) {
    throw unauthorized()
  }

  const key = `device:${tokenHash}`
  if (queries.exceeded(key)) {
    throw tooManyRequests()
  }
  queries.add(key)

  let wire: Uint8Array
  if (request.method === 'GET') {
    wire = decodeQuery(url.searchParams.get('dns'))
  } else {
    requireType(request, DNS_MESSAGE)
    wire = await readBody(request, MAX_QUERY_BYTES)
  }
  if (!isAnswerable(wire)) {
    throw new HttpError(400, 'Invalid DNS query')
  }
  const access = await accessByToken(env.DB, tokenHash)
  if (!access) {
    throw unauthorized()
  }
  const reply = await answer(env, access, wire, 'doh', background)
  if (!reply) {
    throw new HttpError(400, 'Invalid DNS query')
  }
  return new Response(reply as BodyInit, {
    // Answers depend on the device's profile, so shared caches must not keep them.
    headers: {
      'Content-Type': DNS_MESSAGE,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  })
}

async function requireAdmin(request: Request, env: Env): Promise<void> {
  if (
    !env.ADMIN_TOKEN ||
    env.ADMIN_TOKEN.length < MIN_ADMIN_TOKEN ||
    /[^\u0021-\u007e]/.test(env.ADMIN_TOKEN)
  ) {
    throw new HttpError(
      503,
      `ADMIN_TOKEN must be set to at least ${MIN_ADMIN_TOKEN} visible ASCII characters without spaces`,
    )
  }
  const ip = canonicalIp(request.headers.get('CF-Connecting-IP') ?? '') ?? 'unknown'
  const key = ip.includes(':') ? (parseIp(ip)?.slice(0, 8).join(':') ?? 'unknown') : ip
  if (await sameSecret(bearer(request), env.ADMIN_TOKEN)) {
    return
  }
  if (adminFailures.exceeded(key)) {
    throw tooManyRequests()
  }
  adminFailures.add(key)
  throw unauthorized()
}

async function readJson<T>(request: Request, parse: (input: unknown) => T, max = 4096): Promise<T> {
  requireType(request, 'application/json')
  const body = await readBody(request, max)
  try {
    return parse(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body)))
  } catch (error) {
    if (error instanceof ValidationError) {
      throw error
    }
    throw new HttpError(400, 'Request body must be valid JSON')
  }
}

async function handleAdmin(request: Request, url: URL, env: Env): Promise<Response> {
  await requireAdmin(request, env)
  switch (`${request.method} ${url.pathname}`) {
    case 'POST /api/lookup': {
      const { name, type, profileId } = await readJson(request, lookupFields)
      const config = await getConfig(env.DB)
      const profile = config.profiles.find((row) => row.id === profileId)
      if (!profile) {
        throw new HttpError(400, 'Unknown profile')
      }
      const trace: Trace = {}
      const result = await resolve(lookupQuery(name, type), profile, undefined, env.DB, trace)
      const source =
        trace.source && (await listSources(env.DB)).find((item) => item.id === trace.source)?.title
      return json({
        ...trace,
        source,
        decision: result.decision,
        rcode: result.wire[3] & 15,
        addresses: answerAddresses(result.wire),
      })
    }
    case 'GET /api/devices/stats':
      return json(await deviceTotals(env.DB))
    case 'GET /api/blocklists':
      return json(await listSources(env.DB))
    case 'POST /api/blocklists': {
      const id = url.searchParams.get('source')
      if (
        !isSource(id) ||
        (id.startsWith('custom-') && !(await listSources(env.DB)).some((row) => row.id === id))
      ) {
        throw new HttpError(400, 'Unknown blocklist')
      }
      await refreshSource(env.DB, id)
      return json(await listSources(env.DB))
    }
    case 'GET /api/config':
      return json(await getConfig(env.DB))
    case 'PUT /api/config': {
      const { config, revision } = await readJson(
        request,
        (parsed) => ({
          config: validateConfig(parsed),
          revision:
            typeof parsed === 'object' &&
            parsed !== null &&
            'revision' in parsed &&
            typeof parsed.revision === 'number'
              ? parsed.revision
              : undefined,
        }),
        MAX_CONFIG_BYTES,
      )
      if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 0) {
        throw new HttpError(428, 'Include the revision from GET /api/config')
      }
      if (!(await putConfig(env.DB, config, revision))) {
        throw new HttpError(409, 'Configuration changed')
      }
      identityCache.delete(env.DB)
      return json({ ...config, revision: revision + 1 })
    }
    case 'GET /api/stats':
      return json(await getStats(env.DB))
    case 'GET /api/history':
      return json(await historyPage(env.DB))
    case 'POST /api/history':
      return json(await historyPage(env.DB, await readJson(request, historyFilter), 100))
    case 'DELETE /api/history':
      await clearHistory(env.DB)
      return json({ entries: [] })
  }
  const allow = {
    '/api/blocklists': 'GET, POST',
    '/api/config': 'GET, PUT',
    '/api/stats': 'GET',
    '/api/history': 'GET, POST, DELETE',
    '/api/lookup': 'POST',
    '/api/devices/stats': 'GET',
  }[url.pathname]
  if (allow) {
    throw new HttpError(405, 'Method not allowed', { Allow: allow })
  }
  throw new HttpError(404, 'Not found')
}

export async function handleHttp(request: Request, env: Env, background?: Background): Promise<Response> {
  const url = new URL(request.url)
  try {
    if (url.pathname === '/dns-query') {
      return await handleDoh(request, url, env, background)
    }
    if (url.pathname === '/api' || url.pathname.startsWith('/api/')) {
      return await handleAdmin(request, url, env)
    }
  } catch (error) {
    if (error instanceof HttpError) {
      return json({ error: error.message }, error.status, error.headers)
    }
    if (error instanceof ValidationError) {
      return json({ error: error.message }, 400)
    }
    // Deliberately neither logged nor described: the cause may contain names or addresses.
    return json({ error: 'Service unavailable' }, 503)
  }
  return env.ASSETS.fetch(request)
}

/** Plain DNS is open only to exact allowlisted addresses; any doubt, including a database error, is a refusal. */
export async function authorizeClient(
  env: Env,
  ip: string,
  transport: 'udp' | 'tcp',
  background?: Background,
): Promise<Exchange | null> {
  const address = canonicalIp(ip)
  if (!address) {
    return null
  }

  const lookup = async (): Promise<Access | null> => {
    try {
      return (await identities(env.DB)).ips.has(address) ? await accessByIp(env.DB, address) : null
    } catch {
      // oxlint-disable-next-line no-console -- Fixed diagnostic only, never log client identifiers.
      console.error('Orange Hole: D1 unavailable during client authorization')
      return null
    }
  }

  let access = await lookup()
  if (!access) {
    return null
  }
  let checkedAt = Date.now()
  let pendingCheck: Promise<Access | null> | undefined
  const key = `client:${address}`
  return async (wire) => {
    if (wire.byteLength > MAX_QUERY_BYTES || queries.exceeded(key)) {
      return null
    }
    queries.add(key)
    if (Date.now() - checkedAt > REAUTHORIZE_AFTER) {
      // Share one D1 recheck across simultaneous packets on this socket.
      pendingCheck ??= lookup().finally(() => {
        pendingCheck = undefined
      })
      access = await pendingCheck
      checkedAt = Date.now()
    }
    return access && answer(env, access, wire, transport, background)
  }
}

export async function cleanup(env: Env): Promise<void> {
  await expireHistory(env.DB).run()
}
