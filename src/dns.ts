// DNS wire format (RFC 1035) and EDNS(0) (RFC 6891). No I/O and no runtime-specific APIs.

export const RCODE = {
  NOERROR: 0,
  FORMERR: 1,
  SERVFAIL: 2,
  NXDOMAIN: 3,
  NOTIMP: 4,
  REFUSED: 5,
  BADVERS: 16,
} as const
export const TYPE = { A: 1, AAAA: 28, OPT: 41, ANY: 255 } as const

export const HEADER_SIZE = 12
/** Far above any legitimate query; bounds what one client can make us buffer. */
export const MAX_QUERY_SIZE = 4096
export const MAX_MESSAGE_SIZE = 65_535
/** Spectrum drops fragmented UDP; Cloudflare's docs say to stay under 1,200 bytes. */
export const MAX_UDP_PAYLOAD = 1199
const MIN_UDP_PAYLOAD = 512
const LOCAL_TTL = 60
const CLASS_IN = 1

const FLAG_QR = 0x80_00
const FLAG_TC = 0x02_00
const FLAG_RA = 0x00_80
const OPCODE_MASK = 0x78_00
/** Opcode, RD and CD are copied from query to response. */
const ECHOED_FLAGS = OPCODE_MASK | 0x01_00 | 0x00_10

/** `rcode` is what the client should be told about the rejected query. */
export class DnsError extends Error {
  constructor(
    message: string,
    readonly rcode: number = RCODE.FORMERR,
  ) {
    super(message)
    this.name = 'DnsError'
  }
}

export interface Query {
  id: number
  /** Lowercase, without trailing dot; '.' for the root. Unusual bytes are escaped as \. or \DDD. */
  name: string
  type: number
  class: number
  recursionDesired: boolean
  checkingDisabled: boolean
  edns: boolean
  dnssecOk: boolean
  /** Largest UDP response to send to this client. */
  udpSize: number
}

interface Question {
  name: string
  type: number
  class: number
  end: number
}
interface Opt {
  udpSize: number
  extendedRcode: number
  version: number
  flags: number
}

const viewOf = (wire: Uint8Array) => new DataView(wire.buffer, wire.byteOffset, wire.byteLength)

function need(view: DataView, offset: number, length: number): void {
  if (offset + length > view.byteLength) {
    throw new DnsError('truncated message')
  }
}

function labelText(view: DataView, offset: number, length: number): string {
  let text = ''
  for (let i = offset; i < offset + length; i++) {
    let byte = view.getUint8(i)
    if (byte >= 0x41 && byte <= 0x5a) {
      byte += 0x20
    }
    // A literal dot inside a label must not look like a label separator to filter rules.
    if (byte === 0x2e || byte === 0x5c) {
      text += '\\' + String.fromCharCode(byte)
    } else if (byte <= 0x20 || byte >= 0x7f) {
      text += '\\' + String(byte).padStart(3, '0')
    } else {
      text += String.fromCharCode(byte)
    }
  }
  return text
}

/** Nothing but the header precedes the question, so a compression pointer here is never valid. */
function readQuestion(view: DataView): Question {
  const labels: Array<string> = []
  let offset = HEADER_SIZE
  for (;;) {
    need(view, offset, 1)
    const length = view.getUint8(offset++)
    if (length === 0) {
      break
    }
    if (length > 63) {
      throw new DnsError('invalid label in question')
    }
    need(view, offset, length)
    labels.push(labelText(view, offset, length))
    offset += length
    if (offset + 1 - HEADER_SIZE > 255) {
      throw new DnsError('name too long')
    }
  }
  need(view, offset, 4)
  return {
    name: labels.join('.') || '.',
    type: view.getUint16(offset),
    class: view.getUint16(offset + 2),
    end: offset + 4,
  }
}

/** Skips a possibly compressed name. Pointers end a name and are not followed, so this is linear. */
function skipName(view: DataView, start: number): number {
  let offset = start
  for (;;) {
    need(view, offset, 1)
    const length = view.getUint8(offset)
    if (length >= 0xc0) {
      need(view, offset, 2)
      const target = view.getUint16(offset) & 0x3f_ff
      if (target < HEADER_SIZE || target >= start) {
        throw new DnsError('invalid compression pointer')
      }
      return offset + 2
    }
    if (length > 63) {
      throw new DnsError('invalid label')
    }
    offset += 1 + length
    if (offset - start > 255) {
      throw new DnsError('name too long')
    }
    if (length === 0) {
      return offset
    }
  }
}

function checkOptions(view: DataView, start: number, end: number): void {
  let offset = start
  while (offset < end) {
    if (offset + 4 > end) {
      throw new DnsError('malformed EDNS option')
    }
    offset += 4 + view.getUint16(offset + 2)
  }
  if (offset !== end) {
    throw new DnsError('malformed EDNS option')
  }
}

/** Walks every record after the question. `others` counts additional records that are not OPT. */
function readRecords(view: DataView, start: number): { opt: Opt | null; others: number; end: number } {
  const answers = view.getUint16(6) + view.getUint16(8)
  const total = answers + view.getUint16(10)
  let offset = start
  let opt: Opt | null = null
  let others = 0
  for (let i = 0; i < total; i++) {
    const owner = offset
    offset = skipName(view, offset)
    need(view, offset, 10)
    const type = view.getUint16(offset)
    const data = offset + 10
    const end = data + view.getUint16(offset + 8)
    need(view, end, 0)
    if (type === TYPE.OPT) {
      if (opt || i < answers || view.getUint8(owner) !== 0) {
        throw new DnsError('misplaced OPT record')
      }
      checkOptions(view, data, end)
      opt = {
        udpSize: view.getUint16(offset + 2),
        extendedRcode: view.getUint8(offset + 4),
        version: view.getUint8(offset + 5),
        flags: view.getUint16(offset + 6),
      }
    } else if (i >= answers) {
      others++
    }
    offset = end
  }
  return { opt, others, end: offset }
}

/** Strictly parses a standard single-question query. Throws DnsError, whose rcode suits errorResponse. */
export function parseQuery(wire: Uint8Array): Query {
  if (wire.byteLength < HEADER_SIZE) {
    throw new DnsError('message shorter than header')
  }
  if (wire.byteLength > MAX_QUERY_SIZE) {
    throw new DnsError('query too large')
  }
  const view = viewOf(wire)
  const flags = view.getUint16(2)
  if (flags & FLAG_QR) {
    throw new DnsError('message is a response')
  }
  if (flags & OPCODE_MASK) {
    throw new DnsError('unsupported opcode', RCODE.NOTIMP)
  }
  if (flags & FLAG_TC) {
    throw new DnsError('truncated query')
  }
  if (view.getUint16(4) !== 1) {
    throw new DnsError('expected exactly one question')
  }
  if (view.getUint16(6) || view.getUint16(8)) {
    throw new DnsError('unexpected records in query')
  }

  const question = readQuestion(view)
  const { opt, others, end } = readRecords(view, question.end)
  if (end !== wire.byteLength) {
    throw new DnsError('trailing bytes')
  }
  // RFC 6891: return BADVERS for an otherwise well-framed query with an unknown version.
  if (opt && opt.version !== 0) {
    throw new DnsError('unsupported EDNS version', RCODE.BADVERS)
  }
  if (others) {
    throw new DnsError('unsupported additional record', RCODE.NOTIMP)
  }
  if (question.type === 0 || question.type === TYPE.OPT) {
    throw new DnsError('invalid question type')
  }
  // TKEY, TSIG, IXFR, AXFR, MAILB, MAILA: meaningless for a filtering resolver.
  if (question.type >= 249 && question.type <= 254) {
    throw new DnsError('unsupported question type', RCODE.NOTIMP)
  }
  if (question.class !== CLASS_IN) {
    throw new DnsError('unsupported class', RCODE.REFUSED)
  }

  return {
    id: view.getUint16(0),
    name: question.name,
    type: question.type,
    class: question.class,
    recursionDesired: (flags & 0x01_00) !== 0,
    checkingDisabled: (flags & 0x00_10) !== 0,
    edns: opt !== null,
    dnssecOk: opt !== null && (opt.flags & 0x80_00) !== 0,
    udpSize: opt ? Math.min(Math.max(opt.udpSize, MIN_UDP_PAYLOAD), MAX_UDP_PAYLOAD) : MIN_UDP_PAYLOAD,
  }
}

/** Reads what it can from a message that may be malformed. Never throws. */
function salvage(wire: Uint8Array): { question: Uint8Array; opt: Opt | null } {
  const none = { question: new Uint8Array(0), opt: null }
  if (wire.byteLength < HEADER_SIZE) {
    return none
  }
  const view = viewOf(wire)
  if (view.getUint16(4) !== 1) {
    return none
  }
  let question: Uint8Array
  let end: number
  try {
    end = readQuestion(view).end
    question = wire.slice(HEADER_SIZE, end)
  } catch {
    return none
  }
  try {
    return { question, opt: readRecords(view, end).opt }
  } catch {
    return { question, opt: null }
  }
}

interface Message {
  id: number
  flags: number
  question: Uint8Array
  answer?: Uint8Array | undefined
  opt: Opt | null
}

function encode({ id, flags, question, answer, opt }: Message): Uint8Array {
  const answerSize = answer?.byteLength ?? 0
  const wire = new Uint8Array(HEADER_SIZE + question.byteLength + answerSize + (opt ? 11 : 0))
  const view = viewOf(wire)
  view.setUint16(0, id)
  view.setUint16(2, flags)
  view.setUint16(4, question.byteLength ? 1 : 0)
  view.setUint16(6, answer ? 1 : 0)
  view.setUint16(10, opt ? 1 : 0)
  wire.set(question, HEADER_SIZE)
  if (answer) {
    wire.set(answer, HEADER_SIZE + question.byteLength)
  }
  if (opt) {
    const offset = HEADER_SIZE + question.byteLength + answerSize
    view.setUint16(offset + 1, TYPE.OPT)
    view.setUint16(offset + 3, MAX_UDP_PAYLOAD)
    view.setUint8(offset + 5, opt.extendedRcode)
    view.setUint16(offset + 7, opt.flags & 0x80_00)
  }
  return wire
}

function respond(wire: Uint8Array, rcode: number, answer?: Uint8Array): Uint8Array {
  const view = viewOf(wire)
  const { question, opt } = salvage(wire)
  // Codes above 15 need an OPT record to carry their high bits.
  const code = rcode > 15 && !opt ? RCODE.SERVFAIL : rcode
  const flags = wire.byteLength >= 4 ? view.getUint16(2) & ECHOED_FLAGS : 0
  return encode({
    id: wire.byteLength >= 2 ? view.getUint16(0) : 0,
    flags: FLAG_QR | flags | FLAG_RA | (code & 0x0f),
    question,
    answer,
    opt: opt && { ...opt, extendedRcode: code >> 4 },
  })
}

/** Response without records. Accepts malformed queries and never throws. Rcode 0 means "no data". */
export function errorResponse(wire: Uint8Array, rcode: number): Uint8Array {
  return respond(wire, rcode)
}

/**
 * Answers a valid query with one address. If the question asks for another type (AAAA for an IPv4
 * address, MX, ...), the answer is "no data". Throws on an invalid query or address.
 */
export function addressResponse(wire: Uint8Array, ip: string): Uint8Array {
  const { type } = parseQuery(wire)
  const address = parseIp(ip)
  if (!address) {
    throw new TypeError('invalid IP address')
  }
  const recordType = address.byteLength === 4 ? TYPE.A : TYPE.AAAA
  if (type !== recordType && type !== TYPE.ANY) {
    return respond(wire, RCODE.NOERROR)
  }

  const answer = new Uint8Array(12 + address.byteLength)
  const view = viewOf(answer)
  view.setUint16(0, 0xc0_00 | HEADER_SIZE) // pointer to the question name
  view.setUint16(2, recordType)
  view.setUint16(4, CLASS_IN)
  view.setUint32(6, LOCAL_TTL)
  view.setUint16(10, address.byteLength)
  answer.set(address, 12)
  return respond(wire, RCODE.NOERROR, answer)
}

/** Fits a response into `limit` bytes. Too large: no records, and TC set so the client retries over TCP. */
export function truncateResponse(response: Uint8Array, limit: number): Uint8Array {
  if (response.byteLength <= limit) {
    return response
  }
  const view = viewOf(response)
  return encode({ id: view.getUint16(0), flags: view.getUint16(2) | FLAG_TC, ...salvage(response) })
}

/** True when `response` is a response to `query`: same ID and QR set. */
export function answersQuery(query: Uint8Array, response: Uint8Array): boolean {
  if (response.byteLength < HEADER_SIZE || response.byteLength > MAX_MESSAGE_SIZE) {
    return false
  }
  const view = viewOf(response)
  return view.getUint16(0) === viewOf(query).getUint16(0) && (view.getUint16(2) & FLAG_QR) !== 0
}

/** Short garbage and responses must never be answered, or two servers could loop on each other. */
export function isAnswerable(wire: Uint8Array): boolean {
  return wire.byteLength >= HEADER_SIZE && (viewOf(wire).getUint16(2) & FLAG_QR) === 0
}

function parseIpv4(text: string): Array<number> | null {
  const parts = text.split('.')
  if (parts.length !== 4 || !parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part))) {
    return null
  }
  const bytes = parts.map(Number)
  return bytes.every((byte) => byte <= 255) ? bytes : null
}

/** 4 or 16 bytes, or null. Zone IDs, ports and brackets are not accepted. */
export function parseIp(text: string): Uint8Array | null {
  if (!text.includes(':')) {
    const bytes = parseIpv4(text)
    return bytes && Uint8Array.from(bytes)
  }
  const halves = text.split('::')
  if (text.length > 45 || halves.length > 2) {
    return null
  }
  const parsed: Array<Array<number>> = []
  for (const [index, half] of halves.entries()) {
    const bytes: Array<number> = []
    const groups = half === '' ? [] : half.split(':')
    for (const [position, group] of groups.entries()) {
      if (/^[0-9a-f]{1,4}$/i.test(group)) {
        const value = Number.parseInt(group, 16)
        bytes.push(value >> 8, value & 0xff)
        continue
      }
      // Dotted IPv4 is only allowed as the very last group.
      const tail = index === halves.length - 1 && position === groups.length - 1 ? parseIpv4(group) : null
      if (!tail) {
        return null
      }
      bytes.push(...tail)
    }
    parsed.push(bytes)
  }
  const [head = [], tail = []] = parsed
  const size = head.length + tail.length
  if (halves.length === 2 ? size > 14 : size !== 16) {
    return null
  }
  const address = new Uint8Array(16)
  address.set(head, 0)
  address.set(tail, 16 - tail.length)
  return address
}

/** One spelling per address: RFC 5952 for IPv6, and IPv4-mapped IPv6 as IPv4. Null if invalid. */
export function canonicalIp(text: string): string | null {
  const bytes = parseIp(text)
  if (!bytes) {
    return null
  }
  if (bytes.byteLength === 4) {
    return bytes.join('.')
  }
  const view = viewOf(bytes)
  if (view.getUint32(0) === 0 && view.getUint32(4) === 0 && view.getUint32(8) === 0xff_ff) {
    return bytes.subarray(12).join('.')
  }
  const groups = Array.from({ length: 8 }, (_, i) => view.getUint16(i * 2).toString(16))
  let start = 0
  let length = 0
  for (let i = 0; i < 8; i++) {
    let end = i
    while (end < 8 && groups[end] === '0') {
      end++
    }
    if (end - i > length) {
      ;[start, length] = [i, end - i]
    }
    if (end > i) {
      i = end
    }
  }
  if (length < 2) {
    return groups.join(':')
  }
  return `${groups.slice(0, start).join(':')}::${groups.slice(start + length).join(':')}`
}

/** Narrow untyped stream chunks without relying on the constructor's realm. */
export function isByteChunk(chunk: unknown): chunk is Uint8Array {
  return ArrayBuffer.isView(chunk) && Object.prototype.toString.call(chunk) === '[object Uint8Array]'
}

// Names here have already passed the ASCII domain validator.
function encodedName(name: string) {
  return [...name.split('.').flatMap((label) => [label.length, ...new TextEncoder().encode(label)]), 0]
}

export function lookupQuery(name: string, type: number) {
  return Uint8Array.from([
    0,
    0,
    1,
    0,
    0,
    1,
    0,
    0,
    0,
    0,
    0,
    0,
    ...encodedName(name),
    type >> 8,
    type & 255,
    0,
    1,
  ])
}

export function aliasResponse(wire: Uint8Array, targets: Array<string>, ip?: string) {
  const bytes: Array<number> = []
  let owner = [192, 12]
  function add(type: number, data: Array<number>) {
    bytes.push(...owner, 0, type, 0, 1, 0, 0, 0, LOCAL_TTL, 0, data.length, ...data)
  }
  for (const target of targets) {
    const encoded = encodedName(target)
    add(5, encoded)
    owner = encoded
  }
  if (ip) {
    const address = parseIp(ip)
    if (!address) {
      throw new Error('Invalid local address')
    }
    add(address.length === 4 ? 1 : 28, [...address])
  }
  const answer = respond(wire, 0, Uint8Array.from(bytes))
  viewOf(answer).setUint16(6, targets.length + Number(Boolean(ip)))
  return answer
}

// Follow only backwards pointers, with explicit expansion and work bounds.
export function compressedName(wire: Uint8Array, start: number, end: number) {
  const data = viewOf(wire)
  const labels: Array<string> = []
  let offset = start
  let bound = end
  let pointers = 0
  let size = 1
  while (offset < bound) {
    const length = data.getUint8(offset++)
    if (length === 0) {
      if (!pointers && offset !== end) {
        break
      }
      return labels.join('.') || '.'
    }
    if (length >= 192) {
      if (++pointers > 64 || offset >= bound || (pointers === 1 && offset + 1 !== end)) {
        break
      }
      const target = ((length & 63) << 8) | data.getUint8(offset)
      if (target < 12 || target >= start) {
        break
      }
      bound = start
      start = target
      offset = target
      continue
    }
    size += length + 1
    if (size > 255 || length > 63 || offset + length > bound) {
      break
    }
    labels.push(labelText(data, offset, length))
    offset += length
  }
  throw new Error('Invalid compressed name')
}
