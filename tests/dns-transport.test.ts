import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Exchange } from '../src/contracts'
import { addressResponse, errorResponse } from '../src/dns'
import { FrameDecoder, clientIp, frame, handleConnect } from '../src/transport'
import type { Authorize, Limits } from '../src/transport'
import { bytes, header, opt, query, question } from './dns-helpers.test'

const CLIENT = '203.0.113.7:12345'
const QUICK: Partial<Limits> = {
  setupTimeout: 60,
  idleTimeout: 60,
  lifetime: 400,
  queryTimeout: 60,
  writeTimeout: 60,
}
const answerAll: Exchange = async (wire) => addressResponse(wire, '192.0.2.1')
const sleep = (ms: number) =>
  new Promise<void>((resolve) => {
    setTimeout(resolve, ms)
  })

interface FakeOptions {
  protocol?: 'udp'
  remoteAddress?: string | undefined
  open?: () => Promise<SocketInfo>
  stuck?: boolean
}

function fakeSocket({ protocol, remoteAddress, open, stuck }: FakeOptions = {}) {
  const written: Array<Uint8Array> = []
  const state = { reads: 0, closed: false }
  let input!: ReadableStreamDefaultController<Uint8Array>
  const readable = new ReadableStream<Uint8Array>(
    {
      start: (controller) => {
        input = controller
      },
      pull: () => {
        state.reads++
      },
    },
    { highWaterMark: 0 },
  )
  const writable = new WritableStream<Uint8Array>({
    write: (chunk) => (stuck ? new Promise<void>(() => {}) : void written.push(chunk)),
  })
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion, quality/no-chained-type-assertions -- Only the socket methods used by handleConnect are simulated.
  const socket = {
    protocol,
    readable,
    writable,
    closed: new Promise<void>(() => {}),
    opened: open ? open() : Promise.resolve({ remoteAddress }),
    close: async () => {
      state.closed = true
    },
  } as unknown as Socket
  return {
    socket,
    written,
    state,
    send: (...chunks: Array<Uint8Array>) => {
      for (const chunk of chunks) {
        input.enqueue(chunk)
      }
    },
    end: () => input.close(),
    fail: () => input.error(new Error('reset')),
  }
}

const udp = (options: FakeOptions = {}) => fakeSocket({ protocol: 'udp', remoteAddress: CLIENT, ...options })
const tcp = (options: FakeOptions = {}) => fakeSocket({ remoteAddress: CLIENT, ...options })
const idOf = (message: Uint8Array) => message[0] * 256 + message[1]

void test('reads the client IP from a socket address', () => {
  assert.equal(clientIp(CLIENT), '203.0.113.7')
  assert.equal(clientIp('[2001:DB8:0::1]:53'), '2001:db8::1')
  assert.equal(clientIp('[::ffff:203.0.113.7]:53'), '203.0.113.7')
  for (const address of [undefined, '', 'localhost:53', '2001:db8::1', '1.2.3:4', '1.2.3.4:x']) {
    assert.equal(clientIp(address), null, address)
  }
})

void test('decodes frames whatever the chunking', () => {
  const messages = [query('a.b'), query('example.com'), query('c.d', { additional: [opt()] })]
  const stream = bytes(...messages.map(frame))
  for (let size = 1; size <= stream.length; size++) {
    const decoder = new FrameDecoder()
    const decoded: Array<Uint8Array> = []
    for (let i = 0; i < stream.length; i += size) {
      decoded.push(...decoder.push(stream.subarray(i, i + size)))
    }
    assert.deepEqual(decoded, messages)
  }
  for (const length of [
    [0, 0],
    [0, 11],
    [0x10, 1],
    [0xff, 0xff],
  ]) {
    assert.throws(() => [...new FrameDecoder().push(bytes(length))])
  }
})

void test('authorizes by IP and transport', async () => {
  const seen: Array<unknown> = []
  const authorize: Authorize = async (...args) => {
    seen.push(args)
    return answerAll
  }
  for (const fake of [udp(), tcp({ remoteAddress: '[2001:db8::1]:9' })]) {
    fake.end()
    await handleConnect(fake.socket, authorize, QUICK)
  }
  assert.deepEqual(seen, [
    ['203.0.113.7', 'udp'],
    ['2001:db8::1', 'tcp'],
  ])
})

void test('denied clients get no reply and nothing is read', async () => {
  const cases: Array<[string, FakeOptions, Authorize]> = [
    ['null', {}, async () => null],
    [
      'rejects',
      {},
      async () => {
        throw new Error('database down')
      },
    ],
    ['hangs', {}, () => new Promise(() => {})],
    ['no address', { remoteAddress: undefined }, async () => assert.fail('must not authorize')],
    [
      'open fails',
      {
        open: async () => {
          throw new Error('reset')
        },
      },
      async () => assert.fail('must not authorize'),
    ],
    ['never opens', { open: () => new Promise(() => {}) }, async () => assert.fail('must not authorize')],
  ]
  for (const make of [udp, tcp]) {
    for (const [label, options, authorize] of cases) {
      const fake = make(options)
      fake.send(query('a.b'))
      await handleConnect(fake.socket, authorize, QUICK)
      assert.deepEqual([fake.written.length, fake.state.reads], [0, 0], label)
      assert.equal(fake.state.closed, make === tcp, label)
    }
  }
})

void test('UDP answers one datagram per query and skips what must not be answered', async () => {
  const fake = udp()
  const response = errorResponse(query('a.b'), 0)
  fake.send(new Uint8Array(0), bytes([1, 2, 3]), response, query('a.b', { id: 5 }), query('c.d', { id: 6 }))
  fake.end()
  await handleConnect(fake.socket, async () => answerAll, QUICK)
  assert.deepEqual(fake.written, [
    addressResponse(query('a.b', { id: 5 }), '192.0.2.1'),
    addressResponse(query('c.d', { id: 6 }), '192.0.2.1'),
  ])
  assert.equal(fake.state.closed, false)
})

const large = async (wire: Uint8Array) =>
  bytes(header({ id: idOf(wire), flags: 0x81_80, qd: 1, an: 1 }), question('a.b'), [
    0xc0,
    12,
    0,
    16,
    0,
    1,
    0,
    0,
    0,
    1,
    3,
    0,
    ...Array<number>(768).fill(65),
  ])

void test('truncates for UDP according to EDNS, and never for TCP', async () => {
  const wires = [query('a.b', { id: 1 }), query('a.b', { id: 2, additional: [opt({ size: 1000 })] })]
  const overUdp = udp()
  overUdp.send(...wires)
  overUdp.end()
  await handleConnect(overUdp.socket, async () => large, QUICK)
  assert.deepEqual(
    overUdp.written.map((w) => [w.length < 512, (w[2] & 2) !== 0]),
    [
      [true, true],
      [false, false],
    ],
  )

  const overTcp = tcp()
  overTcp.send(frame(wires[0]))
  overTcp.end()
  await handleConnect(overTcp.socket, async () => large, QUICK)
  assert.deepEqual(overTcp.written, [frame(await large(wires[0]))])
})

void test('passes unsupported queries through the rate-limited exchange', async () => {
  const fake = tcp()
  const bad = query('a.b', { class: 3 })
  fake.send(frame(bad))
  fake.end()
  await handleConnect(fake.socket, async () => async (wire) => errorResponse(wire, 5), QUICK)
  assert.deepEqual(fake.written, [frame(errorResponse(bad, 5))])
})

const slowFirst: Exchange = async (wire) => {
  if (idOf(wire) === 1) {
    await sleep(20)
  }
  return answerAll(wire)
}

void test('TCP pipelines, answers out of order, and answers after a half-close', async () => {
  const fake = tcp()
  fake.send(bytes(frame(query('a.b', { id: 1 })), frame(query('a.b', { id: 2 }))))
  fake.end()
  await handleConnect(fake.socket, async () => slowFirst, QUICK)
  assert.deepEqual(
    fake.written.map((w) => idOf(w.subarray(2))),
    [2, 1],
  )
  assert.equal(fake.state.closed, true)
})

void test('exchange failures become SERVFAIL, and repeated ones end the socket', async () => {
  const failures: Array<Exchange> = [
    async () => {
      throw new Error('upstream')
    },
    () => new Promise(() => {}),
    async () => new Uint8Array(3),
    async () => addressResponse(query('a.b', { id: 99 }), '192.0.2.1'),
  ]
  for (const exchange of failures) {
    const fake = udp()
    fake.send(query('a.b'))
    fake.end()
    await handleConnect(fake.socket, async () => exchange, QUICK)
    assert.deepEqual(fake.written, [errorResponse(query('a.b'), 2)])
  }
  const fake = udp()
  fake.send(query('a.b'), query('a.b'), query('a.b'))
  const started = Date.now()
  await handleConnect(fake.socket, async () => failures[0], { idleTimeout: 5000 })
  assert.equal(fake.written.length, 3)
  assert.ok(Date.now() - started < 1000)
})

void test('a null exchange result sends nothing: UDP continues, TCP closes', async () => {
  const dropFirst: Exchange = async (wire) => (idOf(wire) === 1 ? null : answerAll(wire))
  const overUdp = udp()
  overUdp.send(query('a.b', { id: 1 }), query('a.b', { id: 2 }))
  overUdp.end()
  await handleConnect(overUdp.socket, async () => dropFirst, QUICK)
  assert.deepEqual(overUdp.written.map(idOf), [2])

  const overTcp = tcp()
  overTcp.send(frame(query('a.b', { id: 1 })))
  const started = Date.now()
  await handleConnect(overTcp.socket, async () => dropFirst, { idleTimeout: 5000 })
  assert.ok(Date.now() - started < 1000)
  assert.deepEqual([overTcp.written.length, overTcp.state.closed], [0, true])
})

void test('idle sockets and trickled TCP frames time out', async () => {
  await handleConnect(udp().socket, async () => answerAll, QUICK)

  const slow = tcp()
  const wire = frame(query('example.com'))
  let sent = 0
  const trickle = setInterval(() => slow.send(wire.subarray(sent, ++sent)), 10)
  const started = Date.now()
  await handleConnect(slow.socket, async () => answerAll, QUICK)
  clearInterval(trickle)
  assert.ok(Date.now() - started < 250)
  assert.ok(sent < wire.length)
  assert.deepEqual([slow.written.length, slow.state.closed], [0, true])
})

void test('a busy socket still ends at its lifetime', async () => {
  const fake = udp()
  const traffic = setInterval(() => fake.send(query('a.b')), 5)
  const started = Date.now()
  await handleConnect(fake.socket, async () => answerAll, { ...QUICK, lifetime: 100 })
  clearInterval(traffic)
  assert.ok(Date.now() - started < 300)
  assert.ok(fake.written.length > 0)
})

void test('limits queries per socket and queries in flight', async () => {
  const limited = tcp()
  limited.send(bytes(...Array.from({ length: 10 }, (_, id) => frame(query('a.b', { id })))))
  await handleConnect(limited.socket, async () => answerAll, { idleTimeout: 5000, maxQueries: 4 })
  assert.equal(limited.written.length, 4)

  for (const [make, encode, answered] of [
    [udp, (w: Uint8Array) => w, 6],
    [tcp, frame, 6],
  ] as const) {
    const fake = make()
    let active = 0
    let peak = 0
    const exchange: Exchange = async (wire) => {
      peak = Math.max(peak, ++active)
      await sleep(10)
      active--
      return answerAll(wire)
    }
    fake.send(...Array.from({ length: 6 }, (_, id) => encode(query('a.b', { id }))))
    fake.end()
    await handleConnect(fake.socket, async () => exchange, { ...QUICK, maxPending: 2 })
    assert.deepEqual([peak, fake.written.length], [2, answered])
  }
})

void test('broken frames, resets and stuck writers end the socket without rejecting', async () => {
  const broken = tcp()
  broken.send(bytes(frame(query('a.b')), [0, 1]))
  await handleConnect(broken.socket, async () => answerAll, { idleTimeout: 5000 })
  assert.deepEqual([broken.written.length, broken.state.closed], [1, true])

  const reset = tcp()
  reset.fail()
  await handleConnect(reset.socket, async () => answerAll, QUICK)
  assert.equal(reset.state.closed, true)

  const stuck = tcp({ stuck: true })
  stuck.send(frame(query('a.b')))
  const started = Date.now()
  await handleConnect(stuck.socket, async () => answerAll, { ...QUICK, idleTimeout: 5000 })
  assert.ok(Date.now() - started < 1000)
  assert.equal(stuck.state.closed, true)
})
