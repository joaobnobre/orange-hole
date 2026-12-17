import { Buffer } from 'node:buffer'
import assert from 'node:assert/strict'
import { afterEach, beforeEach, mock, test } from 'node:test'
import type { Profile } from '../src/contracts'
import { CACHE_LIMIT, resolve } from '../src/resolver'

const A = 1,
  SOA = 6,
  AAAA = 28,
  HTTPS = 65
const u16 = (n: number) => [(n >> 8) & 255, n & 255]
const u32 = (n: number) => [...u16(n >>> 16), ...u16(n & 65_535)]
const encodeName = (name: string) => [
  ...name
    .split('.')
    .filter(Boolean)
    .flatMap((label) => [label.length, ...Buffer.from(label)]),
  0,
]

interface QueryOptions {
  id?: number
  flags?: number
  qclass?: number
  opt?: { ttl?: number; data?: Array<number> }
}
function query(
  name: string,
  type = A,
  { id = 0x12_34, flags = 0x01_00, qclass = 1, opt }: QueryOptions = {},
): Uint8Array {
  const options = opt?.data ?? []
  return Uint8Array.from([
    ...u16(id),
    ...u16(flags),
    0,
    1,
    0,
    0,
    0,
    0,
    0,
    opt ? 1 : 0,
    ...encodeName(name),
    ...u16(type),
    ...u16(qclass),
    ...(opt ? [0, ...u16(41), ...u16(4096), ...u32(opt.ttl ?? 0), ...u16(options.length), ...options] : []),
  ])
}

type Rr = { type: number; ttl: number; data: Array<number> }
const rr = ({ type, ttl, data }: Rr) => [
  0xc0,
  12,
  ...u16(type),
  0,
  1,
  ...u32(ttl),
  ...u16(data.length),
  ...data,
]
const soa = (ttl: number, minimum: number): Rr => ({
  type: SOA,
  ttl,
  data: [0, 0, ...u32(1), ...u32(2), ...u32(3), ...u32(4), ...u32(minimum)],
})
const address = (ttl: number, ...data: Array<number>): Rr => ({
  type: A,
  ttl,
  data: data.length ? data : [192, 0, 2, 1],
})

/** Builds a reply to the canonical query the resolver sent. */
function reply(
  sent: Uint8Array,
  { rcode = 0, answer = [] as Array<Rr>, authority = [] as Array<Rr> } = {},
): Uint8Array {
  let end = 12
  while (sent[end]) {
    end += sent[end] + 1
  }
  return Uint8Array.from([
    0,
    0,
    0x81,
    0x80 | rcode,
    0,
    1,
    ...u16(answer.length),
    ...u16(authority.length),
    0,
    0,
    ...sent.subarray(12, end + 5),
    ...answer.flatMap(rr),
    ...authority.flatMap(rr),
  ])
}

let profiles = 0
const profile = (overrides: Partial<Profile> = {}): Profile => ({
  id: `profile-${profiles++}`,
  name: 'Test',
  ads: false,
  trackers: false,
  parental: false,
  allow: [],
  block: [],
  records: [],
  ...overrides,
})

const dnsResponse = (wire: Uint8Array, init: ResponseInit = {}) =>
  new Response(Uint8Array.from(wire), { headers: { 'content-type': 'application/dns-message' }, ...init })

interface Call {
  url: string
  init: RequestInit
  body: Uint8Array
}
let calls: Array<Call>
function upstream(respond: (sent: Uint8Array) => Response | Promise<Response>): void {
  mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    const body = new Uint8Array(await new Response(init.body).arrayBuffer())
    calls.push({ url: String(url), init, body })
    return respond(body)
  })
}

const view = (wire: Uint8Array) => new DataView(wire.buffer, wire.byteOffset, wire.byteLength)
const rcodeOf = (wire: Uint8Array) => wire[3] & 15
const answersIn = (wire: Uint8Array) => view(wire).getUint16(6)
const lastTtl = (wire: Uint8Array, rdlength = 4) => view(wire).getUint32(wire.length - rdlength - 6)

beforeEach(() => {
  calls = []
  upstream((sent) => dnsResponse(reply(sent, { answer: [address(300)] })))
})
afterEach(() => {
  mock.timers.reset()
  mock.restoreAll()
})

void test('forwards to the fixed HTTPS upstream and restores the client ID and casing', async () => {
  const wire = query('ExAmple.com')
  const result = await resolve(wire, profile())
  assert.equal(result.decision, 'forwarded')
  assert.equal(result.type, A)
  assert.equal(result.name.toLowerCase(), 'example.com')
  assert.deepEqual(result.wire.subarray(0, 2), wire.subarray(0, 2))
  assert.deepEqual(result.wire.subarray(12, wire.length), wire.subarray(12))
  assert.deepEqual([...result.wire.subarray(-4)], [192, 0, 2, 1])
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, 'https://cloudflare-dns.com/dns-query')
  assert.equal(calls[0].init.method, 'POST')
  assert.equal(calls[0].init.redirect, 'manual')
  assert.deepEqual(calls[0].body, query('example.com', A, { id: 0 }))
})

void test('sends no client identifiers upstream and keeps the DO bit', async () => {
  const subnet = [0, 8, 0, 7, 0, 1, 24, 0, 203, 0, 113]
  await resolve(query('privacy.example', A, { opt: { ttl: 0x80_00, data: subnet } }), profile())
  const { body, init } = calls[0]
  assert.deepEqual(Object.keys(init.headers ?? {}).sort(), ['accept', 'content-type'])
  assert.equal(view(body).getUint16(0), 0)
  assert.equal(Buffer.from(body).includes(Buffer.from([203, 0, 113])), false)
  assert.deepEqual([...body.subarray(-11)], [0, 0, 41, ...u16(1199), 0, 0, 0x80, 0, 0, 0])
})

void test('leaves the query type intact when lowercasing (HTTPS is 0x41)', async () => {
  await resolve(query('type.example', HTTPS), profile())
  assert.deepEqual([...calls[0].body.subarray(-4)], [0, HTTPS, 0, 1])
})

void test('caches until the TTL expires and ages the TTL', async () => {
  mock.timers.enable({ apis: ['Date'], now: 1_000_000 })
  const p = profile()
  assert.equal((await resolve(query('cache.example'), p)).decision, 'forwarded')
  mock.timers.tick(100_000)
  const hit = await resolve(query('CACHE.example', A, { id: 0xbe_ef }), p)
  assert.equal(hit.decision, 'cached')
  assert.equal(view(hit.wire).getUint16(0), 0xbe_ef)
  assert.equal(lastTtl(hit.wire), 200)
  mock.timers.tick(50_000)
  assert.equal(lastTtl((await resolve(query('cache.example'), p)).wire), 150)
  mock.timers.tick(150_000)
  assert.equal((await resolve(query('cache.example'), p)).decision, 'forwarded')
  assert.equal(calls.length, 2)
})

void test('mutating a returned response does not corrupt the cache', async () => {
  const p = profile()
  ;(await resolve(query('mutate.example'), p)).wire.fill(0)
  ;(await resolve(query('mutate.example'), p)).wire.fill(0)
  const hit = await resolve(query('mutate.example'), p)
  assert.equal(hit.decision, 'cached')
  assert.deepEqual([...hit.wire.subarray(-4)], [192, 0, 2, 1])
})

void test('isolates the cache by profile, type and EDNS flags', async () => {
  const p = profile()
  await resolve(query('isolated.example'), p)
  assert.equal((await resolve(query('isolated.example'), profile())).decision, 'forwarded')
  assert.equal((await resolve(query('isolated.example', AAAA), p)).decision, 'forwarded')
  assert.equal(
    (await resolve(query('isolated.example', A, { opt: { ttl: 0x80_00 } }), p)).decision,
    'forwarded',
  )
  assert.equal((await resolve(query('isolated.example'), p)).decision, 'cached')
})

void test('applies a policy change even when the answer is cached', async () => {
  const p = profile()
  await resolve(query('later.example'), p)
  assert.equal(
    (await resolve(query('later.example'), { ...p, block: ['later.example'] })).decision,
    'blocked',
  )
})

void test('bounds the cache and evicts the least recently used entry', async () => {
  const p = profile()
  await resolve(query('keep.bound.example'), p)
  await resolve(query('drop.bound.example'), p)
  for (let i = 0; i < CACHE_LIMIT - 1; i++) {
    await resolve(query(`n${i}.bound.example`), p)
    if (i === 0) {
      await resolve(query('keep.bound.example'), p)
    }
  }
  assert.equal((await resolve(query('keep.bound.example'), p)).decision, 'cached')
  assert.equal((await resolve(query('drop.bound.example'), p)).decision, 'forwarded')
})

void test('negative answers use the SOA minimum and are not cached without an SOA', async () => {
  mock.timers.enable({ apis: ['Date'], now: 1_000_000 })
  const p = profile()
  upstream((sent) => dnsResponse(reply(sent, { rcode: 3, authority: [soa(3600, 60)] })))
  assert.equal(rcodeOf((await resolve(query('missing.example'), p)).wire), 3)
  mock.timers.tick(59_000)
  const aged = await resolve(query('missing.example'), p)
  assert.equal(aged.decision, 'cached')
  assert.equal(lastTtl(aged.wire, 22), 1)
  mock.timers.tick(1000)
  assert.equal((await resolve(query('missing.example'), p)).decision, 'forwarded')

  upstream((sent) => dnsResponse(reply(sent)))
  await resolve(query('empty.example'), p)
  assert.equal((await resolve(query('empty.example'), p)).decision, 'forwarded')
})

void test('does not cache zero TTLs or upstream SERVFAIL', async () => {
  const p = profile()
  upstream((sent) => dnsResponse(reply(sent, { answer: [address(0), address(300)] })))
  await resolve(query('zero.example'), p)
  assert.equal((await resolve(query('zero.example'), p)).decision, 'forwarded')

  upstream((sent) => dnsResponse(reply(sent, { rcode: 2 })))
  await resolve(query('bogus.example'), p)
  const again = await resolve(query('bogus.example'), p)
  assert.equal(again.decision, 'forwarded')
  assert.equal(rcodeOf(again.wire), 2)
})

const patched = (edit: (wire: Uint8Array) => void) => (sent: Uint8Array) => {
  const wire = reply(sent, { answer: [address(300)] })
  edit(wire)
  return dnsResponse(wire)
}
const badUpstreams: Record<string, (sent: Uint8Array) => Response | Promise<Response>> = {
  'network failure': () => Promise.reject(new Error('offline')),
  'HTTP error': (sent) => dnsResponse(reply(sent), { status: 502 }),
  redirect: () => new Response(null, { status: 302, headers: { location: 'https://evil.example' } }),
  'wrong content type': (sent) =>
    new Response(Uint8Array.from(reply(sent)), { headers: { 'content-type': 'text/html' } }),
  'empty body': () => dnsResponse(new Uint8Array()),
  'wrong ID': patched((wire) => {
    wire[1] = 1
  }),
  'not a response': patched((wire) => {
    wire[2] = 1
  }),
  'truncated flag': patched((wire) => {
    wire[2] |= 2
  }),
  'different question': patched((wire) => {
    wire[13] = 122
  }),
  'different type': (sent) => dnsResponse(reply(query('bad.example', AAAA))),
  'cut short': (sent) => dnsResponse(reply(sent, { answer: [address(300)] }).slice(0, -1)),
  'trailing bytes': (sent) => dnsResponse(Uint8Array.from([...reply(sent), 0])),
  'missing records': patched((wire) => {
    wire[7] = 2
  }),
  'forward compression pointer': patched((wire) => {
    wire[wire.length - 15] = 250
  }),
}
for (const [label, respond] of Object.entries(badUpstreams)) {
  void test(`answers SERVFAIL and caches nothing on bad upstream: ${label}`, async () => {
    const p = profile()
    upstream(respond)
    const result = await resolve(query('bad.example'), p)
    assert.equal(result.decision, 'error')
    assert.equal(rcodeOf(result.wire), 2)
    assert.equal(view(result.wire).getUint16(0), 0x12_34)
    upstream((sent) => dnsResponse(reply(sent, { answer: [address(300)] })))
    assert.equal((await resolve(query('bad.example'), p)).decision, 'forwarded')
  })
}

void test('throws on invalid queries without contacting the upstream', async () => {
  await assert.rejects(resolve(new Uint8Array(5), profile()))
  await assert.rejects(resolve(query('short.example').slice(0, -2), profile()))
  assert.equal(calls.length, 0)
})

void test('rejects zone transfers without forwarding them', async () => {
  await assert.rejects(resolve(query('example.com', 252), profile()), { rcode: 4 })
  assert.equal(calls.length, 0)
})

void test('answers internal records locally, with an empty answer for other types', async () => {
  const p = profile({
    block: ['nas.example.com'],
    records: [
      { name: 'nas.example.com', type: 'A', value: '192.168.1.10' },
      { name: 'six.home.arpa', type: 'AAAA', value: 'fd00::1' },
    ],
  })
  const v4 = await resolve(query('NAS.example.com'), p)
  assert.equal(v4.decision, 'local')
  assert.equal(answersIn(v4.wire), 1)
  assert.ok(Buffer.from(v4.wire).includes(Buffer.from([0, 4, 192, 168, 1, 10])))

  const v6 = await resolve(query('six.home.arpa', AAAA), p)
  assert.ok(Buffer.from(v6.wire).includes(Buffer.from([0, 16, 0xfd, ...Array(14).fill(0), 1])))

  const other = await resolve(query('nas.example.com', HTTPS), p)
  assert.equal(other.decision, 'local')
  assert.equal(rcodeOf(other.wire), 0)
  assert.equal(answersIn(other.wire), 0)
  assert.equal(calls.length, 0)
})

void test('blocked queries get NXDOMAIN and stay off the network', async () => {
  const result = await resolve(query('Stats.G.DoubleClick.net'), profile({ ads: true }))
  assert.equal(result.decision, 'blocked')
  assert.equal(rcodeOf(result.wire), 3)
  assert.equal(calls.length, 0)
})

void test('stops an unbounded upstream body as soon as it exceeds the DNS limit', async () => {
  let cancelled = false
  upstream(
    () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(65_535))
            controller.enqueue(Uint8Array.of(0))
          },
          cancel() {
            cancelled = true
          },
        }),
        { headers: { 'content-type': 'application/dns-message' } },
      ),
  )
  const result = await resolve(query('overflow.example'), profile())
  assert.equal(result.decision, 'error')
  assert.equal(cancelled, true)
})

void test('RD=0 answers from cache only, and Age reduces transmitted and cached TTL', async () => {
  const p = profile()
  const nonrecursive = query('age.example', A, { flags: 0 })
  assert.equal(rcodeOf((await resolve(nonrecursive, p)).wire), 5)
  assert.equal(calls.length, 0)
  upstream((sent) =>
    dnsResponse(reply(sent, { answer: [address(60)] }), {
      headers: { 'Content-Type': 'application/dns-message', Age: '50' },
    }),
  )
  mock.timers.enable({ apis: ['Date'], now: 100_000 })
  assert.equal(lastTtl((await resolve(query('age.example'), p)).wire), 10)
  const hit = await resolve(nonrecursive, p)
  assert.equal(hit.decision, 'cached')
  assert.equal(hit.wire[2] & 1, 0)
  mock.timers.tick(10_000)
  assert.equal(rcodeOf((await resolve(nonrecursive, p)).wire), 5)
  assert.equal(calls.length, 1)
})

void test('EDNS replies have a fresh local OPT on misses, hits and missing upstream OPT', async () => {
  const q = query('opt.example', A, { opt: { ttl: 0x80_00 } })
  for (const includeOpt of [true, false]) {
    const p = profile()
    upstream((sent) => {
      const wire = reply(sent, { answer: [address(60)] })
      if (!includeOpt) {
        return dnsResponse(wire)
      }
      wire[11] = 1
      return dnsResponse(Uint8Array.from([...wire, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 5, 0, 12, 0, 1, 42]))
    })
    for (const expected of ['forwarded', 'cached']) {
      const result = await resolve(q, p)
      assert.equal(result.decision, expected)
      assert.equal(result.wire[11], 1)
      assert.deepEqual(Array.from(result.wire.slice(-11)), [0, 0, 41, ...u16(1199), 0, 0, 128, 0, 0, 0])
    }
  }
})

void test('exact and RE2 rules, allow overrides, timed pauses and reply modes', async () => {
  const p = profile({
    blockExact: ['ads.example'],
    blockRegex: [String.raw`^track[0-9]+\.example$`],
    mode: 'zero',
  })
  const blocked = await resolve(query('ads.example'), p)
  assert.equal(blocked.decision, 'blocked')
  assert.deepEqual(blocked.wire.slice(-4), new Uint8Array(4))
  const v6 = await resolve(query('track42.example', AAAA), p)
  assert.equal(v6.decision, 'blocked')
  assert.ok(v6.wire.slice(-16).every((byte) => byte === 0))
  assert.equal(answersIn((await resolve(query('ads.example', HTTPS), p)).wire), 0)
  assert.equal((await resolve(query('sub.ads.example'), p)).decision, 'forwarded')
  const nodata = await resolve(query('ads.example'), { ...p, mode: 'nodata' })
  assert.equal(answersIn(nodata.wire), 0)
  assert.equal(rcodeOf(nodata.wire), 0)
  p.pauseUntil = Date.now() + 30_000
  assert.equal((await resolve(query('ads.example'), p)).decision, 'forwarded')
  assert.equal((await resolve(query('secret.home.arpa'), p)).decision, 'local')
  p.pauseUntil = Date.now() - 1
  assert.equal((await resolve(query('ads.example'), p)).decision, 'blocked')
  assert.equal((await resolve(query('ads.example'), { ...p, allowRegex: ['^ads'] })).decision, 'cached')
  assert.equal(
    (await resolve(query('track42.example'), { ...p, allowExact: ['track42.example'] })).decision,
    'forwarded',
  )
})

void test('local CNAME chains include target addresses, preserve EDNS and never go upstream', async () => {
  const p = profile({
    records: [
      { name: 'alias.home.arpa', type: 'CNAME', value: 'second.home.arpa' },
      { name: 'second.home.arpa', type: 'CNAME', value: 'nas.home.arpa' },
      { name: 'nas.home.arpa', type: 'A', value: '10.0.0.7' },
    ],
  })
  const name = 'alias.home.arpa'
  const a = await resolve(query(name, A, { opt: {} }), p)
  assert.equal(answersIn(a.wire), 3)
  assert.deepEqual(a.wire.slice(-15, -11), Uint8Array.of(10, 0, 0, 7))
  assert.equal(answersIn((await resolve(query(name, 5), p)).wire), 1)
  assert.equal(answersIn((await resolve(query(name, AAAA), p)).wire), 2)
  assert.equal(calls.length, 0)
})

void test('inspects compressed CNAME chains before caching and after policy changes', async () => {
  const name = 'www.example'
  upstream((sent) => {
    const answer = reply(sent, { answer: [{ type: 5, ttl: 60, data: [3, 97, 100, 115, 192, 16] }] })
    const next = rr({ type: 5, ttl: 60, data: encodeName('tracker.example') })
    next[1] = answer.length - 6
    answer[7] = 3
    const final = rr(address(60))
    final[1] = answer.length + 12
    return dnsResponse(Uint8Array.from([...answer, ...next, ...final]))
  })
  const p = profile({ block: ['tracker.example'] })
  const trace = {}
  const q = query(name)
  assert.equal((await resolve(q, p, undefined, undefined, trace)).decision, 'blocked')
  assert.deepEqual(trace, {
    aliases: ['ads.example', 'tracker.example'],
    provider: 'cloudflare',
    reason: 'Always block',
    rule: 'tracker.example',
    matchedName: 'tracker.example',
  })
  assert.equal((await resolve(q, { ...p, allowExact: [name] })).decision, 'forwarded')
  assert.equal((await resolve(q, p)).decision, 'blocked')
  assert.equal(calls.length, 2)
})

void test('CNAME loops and malformed pointers fail closed', async () => {
  for (const data of [
    [192, 12],
    [192, 255],
    [192, 16, 0],
    [3, 97, 98],
  ]) {
    upstream((sent) => dnsResponse(reply(sent, { answer: [{ type: 5, ttl: 60, data }] })))
    assert.equal((await resolve(query('www.example'), profile())).decision, 'error')
  }
})

void test('fallback only on upstream failure, never on NXDOMAIN, and caches stay separate', async () => {
  upstream((sent) =>
    calls.length === 1
      ? new Response(null, { status: 503 })
      : dnsResponse(reply(sent, { answer: [address(30)] })),
  )
  const p = profile({ upstream: 'google', fallback: 'quad9' })
  const q = query('website.example')
  assert.equal((await resolve(q, p)).decision, 'forwarded')
  assert.deepEqual(
    calls.map((c) => c.url),
    ['https://dns.google/dns-query', 'https://dns.quad9.net/dns-query'],
  )
  assert.equal((await resolve(q, p)).decision, 'cached')
  assert.equal((await resolve(q, { ...p, upstream: 'adguard' })).decision, 'forwarded')
  assert.equal(calls.at(-1)?.url, 'https://dns.adguard-dns.com/dns-query')
  upstream((sent) => dnsResponse(reply(sent, { rcode: 3 })))
  assert.equal(rcodeOf((await resolve(query('absent.example'), p)).wire), 3)
  assert.equal(calls.length, 4)
})

void test('DNS SERVFAIL activates the selected backup including through the UDP relay', async () => {
  const relay = {
    fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
      const sent = new Uint8Array(await new Response(init?.body).arrayBuffer())
      return dnsResponse(
        reply(sent, String(input).includes('cloudflare') ? { rcode: 2 } : { answer: [address(10)] }),
      )
    },
  }
  const trace: { provider?: string } = {}
  const answer = await resolve(
    query('backup.example'),
    profile({ fallback: 'quad9' }),
    relay,
    undefined,
    trace,
  )
  assert.equal(trace.provider, 'quad9')
  assert.equal(answersIn(answer.wire), 1)
  assert.equal(calls.length, 0)
})
