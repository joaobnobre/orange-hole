import { PROVIDERS } from './options'
import { aliasResponse, compressedName } from './dns'
import { findSource } from './blocklists'
import { isByteChunk } from './dns'
import type { Profile, Result } from './contracts'
import { MAX_UDP_PAYLOAD, RCODE, TYPE, addressResponse, errorResponse, parseQuery } from './dns'
import type { Query } from './dns'
import { evaluate } from './policy'

export const UPSTREAM = PROVIDERS.cloudflare
const UPSTREAM_TIMEOUT_MS = 4000
const DNS_MESSAGE = 'application/dns-message'

/** Upper bound on cached responses per isolate. */
export const CACHE_LIMIT = 1000
const CACHE_MAX_WIRE = 4096
const CACHE_MAX_TTL = 3600

const { NOERROR, SERVFAIL, NXDOMAIN } = RCODE
const TYPE_SOA = 6

interface DnsRecord {
  start: number
  section: 'answer' | 'authority' | 'additional'
  type: number
  ttl: number
  ttlOffset: number
  end: number
}
interface Message {
  flags: number
  questionEnd: number
  records: Array<DnsRecord>
}
interface CacheEntry {
  wire: Uint8Array
  ttlOffsets: Array<number>
  storedAt: number
  expiresAt: number
}

// Lives in isolate memory only. Keys include the profile, so one profile can never observe
// (through decisions or timing) what another looked up. Policy always runs before the cache.
const cache = new Map<string, CacheEntry>()

const view = (wire: Uint8Array) => new DataView(wire.buffer, wire.byteOffset, wire.byteLength)

// Errors here are deliberately generic: they must never carry a queried name into logs.
function malformed(): never {
  throw new Error('Malformed DNS message')
}

function skipName(wire: Uint8Array, start: number): number {
  for (let offset = start; ;) {
    if (offset - start >= 255) {
      malformed()
    }
    const length = wire[offset]
    if (length === undefined) {
      malformed()
    }
    if (length === 0) {
      return offset + 1
    }
    if (length >= 0xc0) {
      const low = wire[offset + 1]
      if (low === undefined) {
        malformed()
      }
      const target = ((length & 0x3f) << 8) | low
      if (target < 12 || target >= start) {
        malformed()
      }
      return offset + 2
    }
    if (length > 63) {
      malformed()
    }
    offset += length + 1
  }
}

/** Walks every section and requires them to span the message exactly. */
function readMessage(wire: Uint8Array): Message {
  if (wire.length < 12) {
    malformed()
  }
  const data = view(wire)
  if (data.getUint16(4) !== 1) {
    malformed()
  }
  const questionEnd = skipName(wire, 12) + 4
  if (questionEnd > wire.length) {
    malformed()
  }

  const records: Array<DnsRecord> = []
  let offset = questionEnd
  for (const [section, position] of [
    ['answer', 6],
    ['authority', 8],
    ['additional', 10],
  ] as const) {
    for (let left = data.getUint16(position); left > 0; left--) {
      const fixed = skipName(wire, offset)
      if (fixed + 10 > wire.length) {
        malformed()
      }
      const end = fixed + 10 + data.getUint16(fixed + 8)
      if (end > wire.length) {
        malformed()
      }
      records.push({
        start: offset,
        section,
        type: data.getUint16(fixed),
        ttl: data.getUint32(fixed + 4),
        ttlOffset: fixed + 4,
        end,
      })
      offset = end
    }
  }
  if (offset !== wire.length) {
    malformed()
  }
  return { flags: data.getUint16(2), questionEnd, records }
}

/**
 * Rebuilds the query from scratch, keeping only what affects the answer. The client's ID,
 * 0x20 casing and EDNS options (client subnet, cookies) never leave the Worker.
 */
function upstreamQuery(wire: Uint8Array, query: Query, questionEnd: number): Uint8Array {
  const out = new Uint8Array(questionEnd + (query.edns ? 11 : 0))
  const data = view(out)
  data.setUint16(2, 0x01_00 | (view(wire).getUint16(2) & 0x00_30)) // RD, plus the client's AD and CD
  data.setUint16(4, 1)
  out.set(wire.subarray(12, questionEnd), 12)
  // Length bytes are at most 63, so only letters fall in A-Z. Type and class are left alone.
  for (let i = 12; i < questionEnd - 4; i++) {
    if (out[i] >= 65 && out[i] <= 90) {
      out[i] += 32
    }
  }
  if (query.edns) {
    data.setUint16(10, 1)
    data.setUint16(questionEnd + 1, TYPE.OPT)
    data.setUint16(questionEnd + 3, MAX_UDP_PAYLOAD)
    data.setUint32(questionEnd + 5, query.dnssecOk ? 0x80_00 : 0)
  }
  return out
}

async function fetchUpstream(
  query: Uint8Array,
  questionEnd: number,
  endpoint: string,
  relay?: Fetcher,
  timeout = UPSTREAM_TIMEOUT_MS,
): Promise<{ wire: Uint8Array; message: Message }> {
  const send = relay ? relay.fetch.bind(relay) : fetch
  const response = await send(endpoint, {
    method: 'POST',
    headers: { accept: DNS_MESSAGE, 'content-type': DNS_MESSAGE },
    body: query as BodyInit,
    redirect: 'manual',
    signal: AbortSignal.timeout(timeout),
  })
  const contentType = response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase()
  if (response.status !== 200 || contentType !== DNS_MESSAGE) {
    await response.body?.cancel()
    throw new Error('Unexpected upstream response')
  }

  // Bound the decoded body even if Content-Length is missing or compressed.
  if (!response.body) {
    malformed()
  }
  const reader = response.body.getReader()
  const buffer = new Uint8Array(65_535)
  let size = 0
  while (true) {
    const chunk = await reader.read()
    if (chunk.done) {
      break
    }
    const value: unknown = chunk.value
    if (!isByteChunk(value)) {
      malformed()
    }
    if (value.byteLength > buffer.length - size) {
      await reader.cancel()
      malformed()
    }
    buffer.set(value, size)
    size += value.byteLength
  }
  const wire = buffer.slice(0, size)
  const message = readMessage(wire)
  // ID 0, a response to a standard query, not truncated, and for the question we asked.
  if (view(wire).getUint16(0) !== 0 || (message.flags & 0xfa_00) !== 0x80_00) {
    malformed()
  }
  if (message.questionEnd !== questionEnd) {
    malformed()
  }
  for (let i = 12; i < questionEnd; i++) {
    const byte = wire[i]
    const folded = i < questionEnd - 4 && byte >= 65 && byte <= 90 ? byte + 32 : byte
    if (folded !== query[i]) {
      malformed()
    }
  }
  const ageHeader = response.headers.get('Age') ?? '0'
  if (!/^\d+$/.test(ageHeader)) {
    malformed()
  }
  const age = Number(ageHeader)
  const data = view(wire)
  let end = wire.length
  for (const record of message.records) {
    if (record.type !== TYPE.OPT) {
      if (record.ttl > 0x7f_ff_ff_ff) {
        record.ttl = 0
      }
      if (record.type === TYPE_SOA && record.section === 'authority') {
        record.ttl = Math.min(record.ttl, data.getUint32(record.end - 4))
      }
      record.ttl = Math.max(0, record.ttl - age)
      data.setUint32(record.ttlOffset, record.ttl)
      continue
    }
    // Removing an OPT from the middle could invalidate later compression pointers.
    // Reject unsupported layouts, versions and extended failures rather than replaying them.
    if (
      !query[11] ||
      record.section !== 'additional' ||
      record.end !== wire.length ||
      wire[record.start] !== 0 ||
      record.ttl >>> 16
    ) {
      malformed()
    }
    for (let i = record.start + 11; i < record.end;) {
      if (i + 4 > record.end) {
        malformed()
      }
      i += 4 + data.getUint16(i + 2)
      if (i > record.end) {
        malformed()
      }
    }
    end = record.start
    data.setUint16(10, data.getUint16(10) - 1)
  }
  message.records = message.records.filter((record) => record.type !== TYPE.OPT)
  return { wire: wire.subarray(0, end), message }
}

/** Seconds the response may be cached, or 0 if it must not be. */
function cacheTtl(wire: Uint8Array, message: Message, type: number): number {
  const rcode = message.flags & 0xf
  if (rcode !== NOERROR && rcode !== NXDOMAIN) {
    return 0
  }

  let ttl = CACHE_MAX_TTL
  let answered = false
  let soa = false
  for (const record of message.records) {
    if (record.type === TYPE.OPT) {
      if (record.ttl >>> 24) {
        return 0
      } // extended rcode, so not really NOERROR
      continue
    }
    ttl = Math.min(ttl, record.ttl > 0x7f_ff_ff_ff ? 0 : record.ttl) // RFC 2181
    if (record.section === 'answer' && (record.type === type || type === TYPE.ANY)) {
      answered = true
    }
    if (record.section === 'authority' && record.type === TYPE_SOA) {
      if (record.end - record.ttlOffset - 6 < 22) {
        return 0
      }
      soa = true
      ttl = Math.min(ttl, view(wire).getUint32(record.end - 4)) // RFC 2308 negative TTL
    }
  }
  // Negative answers without an SOA say nothing about how long they hold.
  return (answered && rcode === NOERROR) || soa ? ttl : 0
}

function cacheGet(key: string): Uint8Array | undefined {
  const entry = cache.get(key)
  if (!entry) {
    return
  }
  cache.delete(key)
  const now = Date.now()
  if (now >= entry.expiresAt) {
    return
  }
  cache.set(key, entry) // most recently used goes last

  const wire = entry.wire.slice()
  const data = view(wire)
  const age = Math.max(0, Math.floor((now - entry.storedAt) / 1000))
  for (const offset of entry.ttlOffsets) {
    data.setUint32(offset, Math.max(0, data.getUint32(offset) - age))
  }
  return wire
}

function cachePut(key: string, wire: Uint8Array, message: Message, type: number): void {
  const ttl = cacheTtl(wire, message, type)
  if (ttl === 0 || wire.length > CACHE_MAX_WIRE) {
    return
  }
  const storedAt = Date.now()
  cache.delete(key)
  cache.set(key, {
    wire: wire.slice(),
    ttlOffsets: message.records
      .filter((record) => record.type !== TYPE.OPT)
      .map((record) => record.ttlOffset),
    storedAt,
    expiresAt: storedAt + ttl * 1000,
  })
  if (cache.size > CACHE_LIMIT) {
    const oldest = cache.keys().next()
    if (!oldest.done) {
      cache.delete(oldest.value)
    }
  }
}

/** Puts back what upstreamQuery removed: the client's ID, RD bit and question casing. */
function personalize(
  response: Uint8Array,
  client: Uint8Array,
  questionEnd: number,
  query: Query,
): Uint8Array {
  if (query.edns) {
    if (response.byteLength > 65_535 - 11) {
      malformed()
    }
    const offset = response.length
    const out = new Uint8Array(offset + 11)
    out.set(response)
    const data = view(out)
    data.setUint16(10, data.getUint16(10) + 1)
    data.setUint16(offset + 1, TYPE.OPT)
    data.setUint16(offset + 3, MAX_UDP_PAYLOAD)
    data.setUint16(offset + 7, query.dnssecOk ? 0x80_00 : 0)
    response = out
  }
  response.set(client.subarray(0, 2), 0)
  response[2] = (response[2] & 0xfe) | (client[2] & 0x01)
  response.set(client.subarray(12, questionEnd), 12)
  return response
}

export interface Trace {
  reason?: string
  rule?: string
  source?: string
  matchedName?: string
  aliases?: Array<string>
  provider?: string
}

function blockedResponse(wire: Uint8Array, type: number, profile: Profile) {
  if (profile.mode === 'zero') {
    return addressResponse(wire, type === TYPE.AAAA ? '::' : '0.0.0.0')
  }
  return errorResponse(wire, profile.mode === 'nodata' ? NOERROR : NXDOMAIN)
}

async function checkAliases(
  response: Uint8Array,
  message: Message,
  profile: Profile,
  query: Query,
  allowed: boolean,
  db: D1Database | undefined,
  trace: Trace,
) {
  const aliases = new Map<string, string>()
  for (const record of message.records) {
    if (record.section !== 'answer' || record.type !== 5) {
      continue
    }
    const owner = compressedName(response, record.start, record.ttlOffset - 4)
    const target = compressedName(response, record.ttlOffset + 6, record.end)
    if (aliases.size >= 16 || aliases.has(owner)) {
      malformed()
    }
    aliases.set(owner, target)
  }
  if (!aliases.size) {
    return false
  }
  const chain: Array<string> = []
  let name = query.name
  while (aliases.has(name)) {
    const next = aliases.get(name)
    if (!next || chain.includes(next) || next === query.name) {
      malformed()
    }
    chain.push(next)
    name = next
  }
  if (chain.length !== aliases.size) {
    malformed()
  }
  trace.aliases = chain
  if (allowed) {
    return false
  }
  const candidates: Array<string> = []
  for (const target of chain) {
    const verdict = evaluate(target, query.type, profile)
    if (verdict.action === 'block') {
      Object.assign(trace, { reason: verdict.reason, rule: verdict.rule, matchedName: target })
      return true
    }
    if (verdict.action === 'forward' && !verdict.allowed) {
      candidates.push(target)
    }
  }
  if (db && profile.sources?.length && candidates.length) {
    const match = await findSource(db, profile.sources, candidates)
    if (match) {
      Object.assign(trace, {
        reason: 'Community list',
        source: match.source,
        rule: match.rule,
        matchedName: match.name,
      })
      return true
    }
  }
  return false
}

async function forward(upstream: Uint8Array, end: number, profile: Profile, trace: Trace, relay?: Fetcher) {
  const primary = profile.upstream ?? 'cloudflare'
  trace.provider = primary
  try {
    // Leave time for a second attempt within the transport's eight-second deadline.
    const reply = await fetchUpstream(
      upstream,
      end,
      PROVIDERS[primary],
      relay,
      profile.fallback ? 2500 : UPSTREAM_TIMEOUT_MS,
    )
    if (!profile.fallback || (reply.message.flags & 15) !== SERVFAIL) {
      return reply
    }
  } catch (error) {
    if (!profile.fallback) {
      throw error
    }
  }
  trace.provider = profile.fallback
  return fetchUpstream(upstream, end, PROVIDERS[profile.fallback], relay)
}

/**
 * Answers one query under a profile. Throws only when the query itself is invalid; upstream
 * failures become SERVFAIL. Responses may exceed a UDP client's limit: transports truncate.
 */
export async function resolve(
  wire: Uint8Array,
  profile: Profile,
  relay?: Fetcher,
  db?: D1Database,
  trace: Trace = {},
): Promise<Result> {
  const query = parseQuery(wire)
  const { name, type } = query
  const questionEnd = skipName(wire, 12) + 4
  const result = (decision: Result['decision'], response: Uint8Array): Result => ({
    wire: response,
    name,
    type,
    decision,
  })

  try {
    const verdict = evaluate(name, type, profile)
    switch (verdict.action) {
      case 'forward':
        trace.reason = verdict.reason ?? 'No matching rule'
        trace.rule = verdict.rule
        break
      case 'alias':
        trace.aliases = verdict.targets
        trace.reason = 'Local CNAME'
        return result('local', aliasResponse(wire, verdict.targets, verdict.ip))
      case 'address':
        trace.reason = 'Local address'
        return result('local', addressResponse(wire, verdict.ip))
      case 'nodata':
        return result('local', errorResponse(wire, NOERROR))
      case 'nxdomain':
        return result('local', errorResponse(wire, NXDOMAIN))
      case 'block':
        trace.reason = verdict.reason
        trace.rule = verdict.rule
        return result('blocked', blockedResponse(wire, type, profile))
    }

    if (db && profile.sources?.length && !verdict.allowed) {
      const match = await findSource(db, profile.sources, [name])
      if (match) {
        Object.assign(trace, { reason: 'Community list', source: match.source, rule: match.rule })
        return result('blocked', blockedResponse(wire, type, profile))
      }
    }
    const upstream = upstreamQuery(wire, query, questionEnd)
    const key =
      JSON.stringify([profile.id, profile.upstream, profile.fallback]) + String.fromCharCode(...upstream)
    const cached = cacheGet(key)
    if (cached) {
      if (
        await checkAliases(cached, readMessage(cached), profile, query, Boolean(verdict.allowed), db, trace)
      ) {
        return result('blocked', blockedResponse(wire, type, profile))
      }
      return result('cached', personalize(cached, wire, questionEnd, query))
    }

    if (!query.recursionDesired) {
      return result('error', errorResponse(wire, RCODE.REFUSED))
    }

    // Concurrent misses are not coalesced: Workers forbids sharing I/O between requests.
    const { wire: response, message } = await forward(upstream, questionEnd, profile, trace, relay)
    if (await checkAliases(response, message, profile, query, Boolean(verdict.allowed), db, trace)) {
      return result('blocked', blockedResponse(wire, type, profile))
    }
    cachePut(key, response, message, type)
    return result('forwarded', personalize(response, wire, questionEnd, query))
  } catch {
    return result('error', errorResponse(wire, SERVFAIL))
  }
}

export function answerAddresses(wire: Uint8Array) {
  const addresses: Array<string> = []
  for (const record of readMessage(wire).records) {
    if (record.section !== 'answer') {
      continue
    }
    const start = record.ttlOffset + 6
    const size = record.end - start
    if (record.type === 1 && size === 4) {
      addresses.push(wire.slice(start, record.end).join('.'))
    }
    if (record.type === 28 && size === 16) {
      addresses.push(
        Array.from({ length: 8 }, (_, i) =>
          view(wire)
            .getUint16(start + 2 * i)
            .toString(16),
        ).join(':'),
      )
    }
  }
  return addresses.slice(0, 32)
}
