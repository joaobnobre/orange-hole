// Builders for DNS messages, written independently of src/dns.ts. The name matches tests/dns*.test.ts.

export function bytes(...parts: Array<ArrayLike<number>>): Uint8Array {
  return Uint8Array.from(parts.flatMap((part) => Array.from(part)))
}

const u16 = (...values: Array<number>) => values.flatMap((value) => [value >> 8, value & 0xff])

export function header({ id = 0, flags = 0, qd = 0, an = 0, ns = 0, ar = 0 }): Uint8Array {
  return bytes(u16(id, flags, qd, an, ns, ar))
}

export function name(text: string): Uint8Array {
  const labels = text === '' ? [] : text.split('.')
  return bytes(...labels.map((label) => [label.length, ...new TextEncoder().encode(label)]), [0])
}

export function question(text: string, type = 1, qclass = 1): Uint8Array {
  return bytes(name(text), u16(type, qclass))
}

export function opt({ size = 1232, version = 0, flags = 0, data = [] as Array<number> } = {}): Uint8Array {
  return bytes([0], u16(41, size), [0, version], u16(flags, data.length), data)
}

interface QueryOptions {
  id?: number
  flags?: number
  type?: number
  class?: number
  additional?: Array<ArrayLike<number>>
}

export function query(text: string, options: QueryOptions = {}): Uint8Array {
  const { id = 1, flags = 0x01_00, type = 1, class: qclass = 1, additional = [] } = options
  return bytes(
    header({ id, flags, qd: 1, ar: additional.length }),
    question(text, type, qclass),
    ...additional,
  )
}
