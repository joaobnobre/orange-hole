import { Buffer } from 'node:buffer'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  DnsError,
  RCODE,
  TYPE,
  addressResponse,
  answersQuery,
  canonicalIp,
  errorResponse,
  isAnswerable,
  parseIp,
  parseQuery,
  truncateResponse,
} from '../src/dns'
import { bytes, header, name, opt, query, question } from './dns-helpers.test'

const rcodeOf = (wire: Uint8Array): number => {
  try {
    parseQuery(wire)
  } catch (error) {
    assert.ok(error instanceof DnsError, `expected DnsError, got ${String(error)}`)
    return error.rcode
  }
  return assert.fail('expected parseQuery to throw')
}

void test('parses a plain query', () => {
  assert.deepEqual(parseQuery(query('WWW.Example.com', { id: 0xbe_ef })), {
    id: 0xbe_ef,
    name: 'www.example.com',
    type: 1,
    class: 1,
    recursionDesired: true,
    checkingDisabled: false,
    edns: false,
    dnssecOk: false,
    udpSize: 512,
  })
})

void test('parses a query that is a view into a larger buffer', () => {
  const wire = query('example.com')
  const larger = new Uint8Array(wire.length + 20).fill(0xff)
  larger.set(wire, 7)
  assert.equal(parseQuery(larger.subarray(7, 7 + wire.length)).name, 'example.com')
})

void test('names the root and escapes bytes that could disguise a name', () => {
  assert.equal(parseQuery(query('')).name, '.')
  const dotted = bytes(header({ qd: 1 }), [7, ...Buffer.from('ads.com'), 0], [0, 1, 0, 1])
  assert.equal(parseQuery(dotted).name, String.raw`ads\.com`)
  const odd = bytes(header({ qd: 1 }), [4, 0x5c, 0, 0x20, 0xff, 0], [0, 1, 0, 1])
  assert.equal(parseQuery(odd).name, String.raw`\\\000\032\255`)
})

const parse = (size: number, flags = 0) => parseQuery(query('a.b', { additional: [opt({ size, flags })] }))

void test('reads EDNS and clamps the UDP size', () => {
  assert.equal(parse(0).udpSize, 512)
  assert.equal(parse(900).udpSize, 900)
  assert.equal(parse(65_535).udpSize, 1199)
  assert.equal(parse(1232, 0x80_00).dnssecOk, true)
  assert.equal(parse(1232).edns, true)
})

void test('accepts well-formed EDNS options and rejects broken ones', () => {
  parseQuery(query('a.b', { additional: [opt({ data: [0, 10, 0, 2, 1, 2, 0, 12, 0, 0] })] }))
  assert.equal(rcodeOf(query('a.b', { additional: [opt({ data: [0, 10, 0, 9, 1] })] })), RCODE.FORMERR)
  assert.equal(rcodeOf(query('a.b', { additional: [opt({ data: [0, 10] })] })), RCODE.FORMERR)
})

void test('rejects unsupported queries with the right rcode', () => {
  assert.equal(rcodeOf(query('a.b', { flags: 0x28_00 })), RCODE.NOTIMP)
  assert.equal(rcodeOf(query('a.b', { type: 252 })), RCODE.NOTIMP)
  assert.equal(rcodeOf(query('a.b', { class: 3 })), RCODE.REFUSED)
  assert.equal(rcodeOf(query('a.b', { additional: [opt({ version: 1 })] })), RCODE.BADVERS)
  assert.equal(rcodeOf(query('a.b', { additional: [[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]] })), RCODE.NOTIMP)
})

void test('rejects malformed queries', () => {
  const good = query('example.com')
  const cases: Record<string, Uint8Array> = {
    empty: new Uint8Array(0),
    response: query('a.b', { flags: 0x81_80 }),
    'TC set': query('a.b', { flags: 0x03_00 }),
    'no question': header({}),
    'two questions': bytes(header({ qd: 2 }), question('a.b'), question('c.d')),
    'answer in query': bytes(header({ qd: 1, an: 1 }), question('a.b')),
    'trailing bytes': bytes(good, [0]),
    'compressed question': bytes(header({ qd: 1 }), [0xc0, 12], [0, 1, 0, 1]),
    'reserved label type': bytes(header({ qd: 1 }), [0x40, 0], [0, 1, 0, 1]),
    'name too long': query(Array(4).fill('a'.repeat(63)).join('.')),
    'type zero': query('a.b', { type: 0 }),
    'two OPT records': query('a.b', { additional: [opt(), opt()] }),
    'OPT with a name': query('a.b', { additional: [bytes(name('x'), opt().slice(1))] }),
    'missing additional record': bytes(header({ qd: 1, ar: 1 }), question('a.b')),
    'self-referencing pointer': query('a.b', { additional: [[0xc0, 21, 0, 41, 0, 0, 0, 0, 0, 0, 0, 0]] }),
    'too large': query('a.b', {
      additional: [opt({ data: [0, 12, 0x10, 0, ...Array<number>(4096).fill(0)] })],
    }),
  }
  for (const [label, wire] of Object.entries(cases)) {
    assert.equal(rcodeOf(wire), RCODE.FORMERR, label)
  }
  parseQuery(query([...Array(3).fill('a'.repeat(63)), 'a'.repeat(61)].join('.'))) // exactly 255 bytes
})

void test('survives every truncation and random corruption', () => {
  const good = query('www.example.com', { additional: [opt({ data: [0, 10, 0, 2, 1, 2] })] })
  for (let length = 0; length < good.length; length++) {
    assert.throws(() => parseQuery(good.subarray(0, length)), DnsError)
    errorResponse(good.subarray(0, length), RCODE.FORMERR)
  }
  let seed = 1
  const random = (limit: number) => (seed = (seed * 48_271) % 0x7f_ff_ff_ff) % limit
  for (let i = 0; i < 20_000; i++) {
    const wire = good.slice()
    for (let j = 0; j <= random(4); j++) {
      wire[random(wire.length)] = random(256)
    }
    try {
      parseQuery(wire)
    } catch (error) {
      assert.ok(error instanceof DnsError)
    }
    assert.ok(errorResponse(wire, RCODE.FORMERR).length <= wire.length + 11)
    truncateResponse(wire, 12)
  }
})

void test('errorResponse echoes the question, flags and EDNS', () => {
  const wire = query('ExAmple.com', { id: 7, flags: 0x01_10, additional: [opt({ flags: 0x80_00 })] })
  const response = errorResponse(wire, RCODE.NXDOMAIN)
  assert.deepEqual(
    response,
    bytes(
      header({ id: 7, flags: 0x81_93, qd: 1, ar: 1 }),
      question('ExAmple.com'),
      opt({ size: 1199, flags: 0x80_00 }),
    ),
  )
  assert.deepEqual(
    errorResponse(query('a.b', { id: 7 }), RCODE.SERVFAIL),
    bytes(header({ id: 7, flags: 0x81_82, qd: 1 }), question('a.b')),
  )
})

void test('errorResponse carries BADVERS in OPT', () => {
  const response = errorResponse(query('a.b', { additional: [opt({ version: 1 })] }), RCODE.BADVERS)
  assert.equal(response[3] & 0x0f, 0)
  assert.deepEqual(Array.from(response.slice(-6)), [1, 0, 0, 0, 0, 0])
})

void test('errorResponse copes with garbage', () => {
  assert.deepEqual(errorResponse(new Uint8Array(0), 1), header({ flags: 0x80_81 }))
  assert.deepEqual(errorResponse(bytes([1, 2, 3]), 1), header({ id: 0x01_02, flags: 0x80_81 }))
  assert.deepEqual(
    errorResponse(bytes(header({ id: 9, qd: 1 }), [60, 1]), 1),
    header({ id: 9, flags: 0x80_81 }),
  )
})

void test('addressResponse answers matching types and gives no data otherwise', () => {
  const a = addressResponse(query('a.b', { id: 7 }), '192.0.2.1')
  assert.deepEqual(
    a,
    bytes(
      header({ id: 7, flags: 0x81_80, qd: 1, an: 1 }),
      question('a.b'),
      [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1],
    ),
  )
  const aaaa = addressResponse(query('a.b', { type: TYPE.AAAA, additional: [opt()] }), '2001:db8::1')
  assert.deepEqual(Array.from(aaaa.slice(6, 12)), [0, 1, 0, 0, 0, 1])
  assert.deepEqual(
    Array.from(aaaa.slice(-11 - 16, -11)),
    [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
  )
  for (const [type, ip] of [
    [28, '192.0.2.1'],
    [1, '::1'],
    [15, '192.0.2.1'],
  ] as const) {
    assert.deepEqual(addressResponse(query('a.b', { type }), ip), errorResponse(query('a.b', { type }), 0))
  }
  assert.throws(() => addressResponse(query('a.b'), '1.2.3'), TypeError)
  assert.throws(() => addressResponse(new Uint8Array(3), '1.2.3.4'), DnsError)
})

void test('truncateResponse drops records, sets TC and keeps rcode and EDNS', () => {
  const record = [0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 1, 2, 0, ...Array<number>(512).fill(65)]
  const big = bytes(
    header({ id: 3, flags: 0x81_a3, qd: 1, an: 1, ar: 1 }),
    question('a.b'),
    record,
    opt({ size: 4096, flags: 0x80_00 }),
  )
  assert.equal(truncateResponse(big, big.length), big)
  assert.deepEqual(
    truncateResponse(big, 512),
    bytes(
      header({ id: 3, flags: 0x83_a3, qd: 1, ar: 1 }),
      question('a.b'),
      opt({ size: 1199, flags: 0x80_00 }),
    ),
  )
})

void test('matches responses to queries and refuses to answer responses', () => {
  const wire = query('a.b', { id: 5 })
  assert.equal(answersQuery(wire, errorResponse(wire, 0)), true)
  assert.equal(answersQuery(wire, errorResponse(query('a.b', { id: 6 }), 0)), false)
  assert.equal(answersQuery(wire, wire), false)
  assert.equal(answersQuery(wire, new Uint8Array(4)), false)
  assert.equal(isAnswerable(wire), true)
  assert.equal(isAnswerable(errorResponse(wire, 0)), false)
  assert.equal(isAnswerable(new Uint8Array(0)), false)
})

void test('parses and canonicalizes IP addresses', () => {
  const cases: Array<[string, string | null]> = [
    ['192.0.2.1', '192.0.2.1'],
    ['2001:DB8:0:0:0:0:0:1', '2001:db8::1'],
    ['::', '::'],
    ['::1', '::1'],
    ['1::', '1::'],
    ['1:0:0:2:0:0:0:3', '1:0:0:2::3'],
    ['1:0:2:3:4:5:6:7', '1:0:2:3:4:5:6:7'],
    ['::ffff:192.0.2.1', '192.0.2.1'],
    ['::ffff:c000:201', '192.0.2.1'],
    ['1:2:3:4:5:6:7::', '1:2:3:4:5:6:7:0'],
    ['', null],
    ['1.2.3', null],
    ['1.2.3.256', null],
    ['01.2.3.4', null],
    ['1.2.3.4.5', null],
    ['1:2', null],
    ['1::2::3', null],
    [':::', null],
    ['1:2:3:4:5:6:7:8:9', null],
    ['1:2:3:4:5:6:7:8::', null],
    [':1::', null],
    ['fe80::1%eth0', null],
    ['1.2.3.4::', null],
    ['::1.2.3.4:5', null],
    ['::12345', null],
    ['[::1]', null],
  ]
  for (const [input, expected] of cases) {
    assert.equal(canonicalIp(input), expected, input)
  }
  assert.equal(parseIp('::1')?.length, 16)
})
