import { isByteChunk } from './dns'
// Inbound DNS over UDP and TCP for the Workers connect() handler.
// https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/
import type { Exchange } from './contracts'
import {
  DnsError,
  HEADER_SIZE,
  MAX_QUERY_SIZE,
  RCODE,
  answersQuery,
  canonicalIp,
  errorResponse,
  isAnswerable,
  parseQuery,
  truncateResponse,
} from './dns'

export type Authorize = (ip: string, transport: 'udp' | 'tcp') => Promise<Exchange | null>

/** Times in milliseconds. All limits apply to one TCP connection or one UDP flow. */
export interface Limits {
  /** For the socket to open, and again for authorization. */
  setupTimeout: number
  /** The next complete query must arrive within this time, so trickling bytes does not extend it. */
  idleTimeout: number
  /** No new queries after this. The client's next connection or flow is authorized afresh. */
  lifetime: number
  queryTimeout: number
  writeTimeout: number
  maxQueries: number
  /** At this many pending queries, both transports pause reads. */
  maxPending: number
  /** Ends the invocation after this many failures in a row, as it may be out of subrequests. */
  maxFailures: number
}

export const DEFAULT_LIMITS: Limits = {
  setupTimeout: 5000,
  idleTimeout: 10_000,
  lifetime: 60_000,
  queryTimeout: 8000,
  writeTimeout: 5000,
  maxQueries: 40,
  maxPending: 6,
  maxFailures: 3,
}

async function withTimeout<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | null = null
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('timed out')), Math.max(ms, 0))
  })
  try {
    return await Promise.race([work, timeout])
  } finally {
    if (timer !== null) {
      clearTimeout(timer)
    }
  }
}

/** Extracts the canonical IP from "203.0.113.7:12345" or "[2001:db8::1]:12345". */
export function clientIp(remoteAddress: string | undefined): string | null {
  const match = /^(?:\[([^\]]+)\]|([\d.]+))(?::\d{1,5})?$/.exec(remoteAddress ?? '')
  const address = match?.[1] ?? match?.[2]
  return address ? canonicalIp(address) : null
}

/** Splits a TCP byte stream into messages with a two-byte length prefix (RFC 1035, 4.2.2). */
export class FrameDecoder {
  #target = new Uint8Array(2)
  #filled = 0
  #inBody = false;

  /** Throws on a length no valid query can have; the stream cannot be resynchronized after that. */
  *push(chunk: Uint8Array): Generator<Uint8Array> {
    let offset = 0
    while (offset < chunk.byteLength) {
      const part = chunk.subarray(offset, offset + this.#target.byteLength - this.#filled)
      this.#target.set(part, this.#filled)
      this.#filled += part.byteLength
      offset += part.byteLength
      if (this.#filled < this.#target.byteLength) {
        return
      }

      const complete = this.#target
      const wasBody = this.#inBody
      this.#filled = 0
      this.#inBody = !wasBody
      if (wasBody) {
        this.#target = new Uint8Array(2)
        yield complete
      } else {
        const length = new DataView(complete.buffer).getUint16(0)
        if (length < HEADER_SIZE || length > MAX_QUERY_SIZE) {
          throw new DnsError('invalid frame length')
        }
        this.#target = new Uint8Array(length)
      }
    }
  }
}

export function frame(message: Uint8Array): Uint8Array {
  const framed = new Uint8Array(2 + message.byteLength)
  new DataView(framed.buffer).setUint16(0, message.byteLength)
  framed.set(message, 2)
  return framed
}

/** Opens and authorizes the socket without reading from it. Any doubt or failure means null. */
async function admit(
  socket: Socket,
  transport: 'udp' | 'tcp',
  authorize: Authorize,
  limits: Limits,
): Promise<Exchange | null> {
  try {
    const { remoteAddress } = await withTimeout(socket.opened, limits.setupTimeout)
    const ip = clientIp(remoteAddress)
    return ip ? await withTimeout(authorize(ip, transport), limits.setupTimeout) : null
  } catch {
    return null
  }
}

/**
 * Serves one TCP connection or UDP flow. Clients that are not authorized get no reply and nothing
 * they sent is read. Resolves when the socket is finished; network errors do not reject.
 */
export async function handleConnect(
  socket: Socket,
  authorize: Authorize,
  overrides: Partial<Limits> = {},
): Promise<void> {
  const limits = { ...DEFAULT_LIMITS, ...overrides }
  // `protocol` is missing without the udp_ingress flag, and then only TCP can arrive.
  const transport = socket.protocol === 'udp' ? 'udp' : 'tcp'
  socket.closed.catch(() => {})

  const exchange = await admit(socket, transport, authorize, limits)
  if (exchange) {
    await serve(socket, transport, exchange, limits)
  }
  // A UDP flow is ended by returning from connect(), not by close().
  if (transport === 'tcp') {
    await withTimeout(socket.close(), limits.writeTimeout).catch(() => {})
  }
}

async function serve(
  socket: Socket,
  transport: 'udp' | 'tcp',
  exchange: Exchange,
  limits: Limits,
): Promise<void> {
  const reader = socket.readable.getReader()
  const writer = socket.writable.getWriter()
  writer.closed.catch(() => {})
  const pending = new Set<Promise<void>>()
  const decoder = new FrameDecoder()
  const expires = Date.now() + limits.lifetime
  let accepted = 0
  let failures = 0
  let stopped = false
  let wake: () => void
  const stopping = new Promise<void>((resolve) => {
    wake = resolve
  })

  /** Stops reading at once, even mid-read. Replies already in progress are still written. */
  function stop(): void {
    stopped = true
    wake()
  }

  /** The reply to one message, or null to send nothing. */
  async function answer(wire: Uint8Array): Promise<Uint8Array | null> {
    if (!isAnswerable(wire)) {
      return null
    }
    // All replies, including protocol errors, must pass the exchange's quota and revocation checks.
    let udpSize = 512
    if (transport === 'udp') {
      try {
        udpSize = parseQuery(wire).udpSize
      } catch {
        /* Conservative limit for DNS errors. */
      }
    }
    let response: Uint8Array | null
    try {
      response = await withTimeout(exchange(wire), limits.queryTimeout)
      if (response && !answersQuery(wire, response)) {
        throw new Error('mismatched response')
      }
      failures = 0
    } catch {
      if (++failures >= limits.maxFailures) {
        stop()
      }
      response = errorResponse(wire, RCODE.SERVFAIL)
    }
    return response && transport === 'udp' ? truncateResponse(response, udpSize) : response
  }

  async function process(wire: Uint8Array): Promise<void> {
    try {
      const response = await answer(wire)
      if (response) {
        // One write is one datagram on UDP, and keeps concurrent TCP replies from interleaving.
        await withTimeout(writer.write(transport === 'tcp' ? frame(response) : response), limits.writeTimeout)
      } else if (transport === 'tcp') {
        stop() // Closing tells a TCP client at once that no answer is coming.
      }
    } catch {
      stop()
    }
  }

  function accept(wire: Uint8Array): void {
    const task = process(wire).finally(() => pending.delete(task))
    pending.add(task)
    if (++accepted >= limits.maxQueries) {
      stop()
    }
  }

  try {
    let idleUntil = Date.now() + limits.idleTimeout
    while (!stopped) {
      const result = await withTimeout(
        Promise.race([reader.read(), stopping]),
        Math.min(idleUntil, expires) - Date.now(),
      )
      if (!result || result.done) {
        break
      }
      const value: unknown = result.value
      if (!isByteChunk(value)) {
        break
      }
      if (transport === 'udp') {
        // An empty datagram is valid input, not the end of the flow.
        while (pending.size >= limits.maxPending) {
          await Promise.race(pending)
        }
        if (stopped || Date.now() >= expires) {
          break
        }
        accept(value)
        idleUntil = Date.now() + limits.idleTimeout
        continue
      }
      for (const wire of decoder.push(value)) {
        while (pending.size >= limits.maxPending) {
          await Promise.race(pending)
        }
        if (stopped || Date.now() >= expires) {
          break
        }
        accept(wire)
        idleUntil = Date.now() + limits.idleTimeout
      }
    }
  } catch {
    // Idle or expired, a broken frame, or a lost connection: finish what is pending and close.
  }

  await Promise.all(pending)
  await withTimeout(reader.cancel(), limits.writeTimeout).catch(() => {})
  if (transport === 'tcp') {
    await withTimeout(writer.close(), limits.writeTimeout).catch(() => {})
  }
  reader.releaseLock()
  writer.releaseLock()
}
