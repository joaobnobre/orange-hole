import { Buffer } from 'node:buffer'
import { parse } from 'jsonc-parser'
import type { ParseError } from 'jsonc-parser'
import type { Stats } from '../src/store'

import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync, cpSync } from 'node:fs'
import { createSocket } from 'node:dgram'
import { createConnection, createServer } from 'node:net'
import { once } from 'node:events'
import { setTimeout as delay } from 'node:timers/promises'
import { resolve } from 'node:path'

const checkBrowser = process.argv.includes('--browser') || process.env.CHECK_BROWSER === '1'
const host = '127.0.0.1'
async function freePort() {
  const server = createServer().listen(0, host)
  await once(server, 'listening')
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  const { port } = address
  server.close()
  return port
}
const port = await freePort()
const http = await freePort()
const base = 'http://' + host + ':' + http
const tmp = mkdtempSync(resolve('.smoke-'))
const admin = randomBytes(32).toString('hex')
const token = randomBytes(32).toString('hex')
const errors: Array<ParseError> = []
const config: unknown = parse(readFileSync('wrangler.jsonc', 'utf8'), errors, {
  allowTrailingComma: true,
})
assert.equal(errors.length, 0, 'Invalid wrangler.jsonc')
assert.ok(
  config &&
    typeof config === 'object' &&
    'main' in config &&
    'connect' in config &&
    Array.isArray(config.connect),
)
function setPort(listener: unknown, value: number) {
  assert.ok(listener && typeof listener === 'object' && 'port' in listener)
  listener.port = value
}
async function historyLength() {
  const data: unknown = await (await api('history')).json()
  assert.ok(data && typeof data === 'object' && 'entries' in data && Array.isArray(data.entries))
  return data.entries.length
}
async function getStats(): Promise<Stats> {
  const data: unknown = await (await api('stats')).json()
  assert.ok(
    data &&
      typeof data === 'object' &&
      'blocked' in data &&
      'cached' in data &&
      'forwarded' in data &&
      'local' in data &&
      'error' in data,
  )
  const { blocked, cached, forwarded, local, error } = data
  assert.ok(
    typeof blocked === 'number' &&
      typeof cached === 'number' &&
      typeof forwarded === 'number' &&
      typeof local === 'number' &&
      typeof error === 'number',
  )
  return { blocked, cached, forwarded, local, error }
}
const bin = resolve('node_modules/.bin/wrangler')
const opts = {
  cwd: tmp,
  env: {
    ...process.env,
    WRANGLER_SEND_METRICS: 'false',
    WRANGLER_HIDE_BANNER: 'true',
  },
}
function query(name: string) {
  return Buffer.concat([
    Buffer.from('120001000001000000000000', 'hex'),
    ...name.split('.').map((s) => Buffer.from(String.fromCharCode(s.length) + s)),
    Buffer.from([0, 0, 1, 0, 1]),
  ])
}
async function udp(q: Buffer, timeout = 3000) {
  const socket = createSocket('udp4')
  try {
    const received = once(socket, 'message', {
      signal: AbortSignal.timeout(timeout),
    })
    socket.send(q, port, host)
    const packet: unknown = (await received)[0]
    assert.ok(Buffer.isBuffer(packet))
    return packet
  } finally {
    socket.close()
  }
}
async function burst(q: Buffer, count: number) {
  const socket = createSocket('udp4')
  try {
    socket.connect(port, host)
    await once(socket, 'connect')
    const ids = new Set<number>()
    const done = new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(Error('UDP burst ' + ids.size + '/' + count)), 5000)
      socket.on('error', reject)
      socket.on('message', (reply) => {
        if (reply.length < 16 || !reply.subarray(-4).equals(Buffer.from([10, 0, 0, 42]))) {
          return
        }
        const id = reply.readUInt16BE()
        if (id < count) {
          ids.add(id)
        }
        if (ids.size === count) {
          clearTimeout(timer)
          resolve()
        }
      })
    })
    for (let id = 0; id < count; id++) {
      const packet = Buffer.from(q)
      packet.writeUInt16BE(id)
      socket.send(packet)
    }
    await done
    console.log('UDP burst from one source port', ids.size, '/', count)
  } finally {
    socket.close()
  }
}

async function tcp(q: Buffer) {
  const s = createConnection({ host, port })
  s.setTimeout(3000, () => s.destroy(Error('TCP timeout')))
  try {
    s.write(Buffer.from([0, q.length]))
    s.write(q)
    let data = Buffer.alloc(0)
    for await (const chunk of s) {
      data = Buffer.concat([data, chunk])
      if (data.length >= 2 && data.length >= 2 + data.readUInt16BE()) {
        return data.subarray(2)
      }
    }
    throw Error('TCP closed without response')
  } finally {
    s.destroy()
  }
}
function api(path: string, method = 'GET', body?: unknown) {
  return fetch(base + '/api/' + path, {
    method,
    headers: {
      Authorization: 'Bearer ' + admin,
      'Content-Type': 'application/json',
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}
let child: ReturnType<typeof spawn> | undefined
try {
  for (const dir of ['src', 'public', 'migrations']) {
    cpSync(dir, tmp + '/' + dir, { recursive: true })
  }
  cpSync('scripts/upstream.ts', tmp + '/upstream.ts')
  config.main = 'entry.ts'
  for (const listener of config.connect) {
    setPort(listener, port)
  }
  writeFileSync(tmp + '/entry.ts', "import './upstream'; export {default, UdpDoh} from './src/index'")
  writeFileSync(tmp + '/wrangler.json', JSON.stringify(config))
  writeFileSync(tmp + '/.dev.vars', 'ADMIN_TOKEN=' + admin, { mode: 0o600 })
  execFileSync(bin, ['d1', 'migrations', 'apply', 'DB', '--local'], {
    ...opts,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  child = spawn(bin, ['dev', '--local', '--ip', host, '--port', String(http), '--log-level', 'error'], {
    ...opts,
    detached: true,
    stdio: 'inherit',
  })
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) {
      throw Error('Wrangler exited')
    }
    if (await fetch(base, { signal: AbortSignal.timeout(1000) }).catch(() => null)) {
      break
    }
    await delay(120)
  }
  assert.equal((await fetch(base)).status, 200)
  assert.equal((await fetch(base + '/api/config')).status, 401)
  await assert.rejects(udp(query('printer.test'), 450), { name: 'AbortError' })
  if (checkBrowser) {
    const firstToken = await (await import('./dashboard')).firstRun(base, admin)
    const printer = query('printer.home.arpa')
    const address = Buffer.from([10, 0, 0, 42])
    assert.deepEqual((await udp(printer)).subarray(-4), address)
    assert.equal((await tcp(query('ads.example.org')))[3] & 15, 3)
    const doh = await fetch(base + '/dns-query?dns=' + printer.toString('base64url'), {
      headers: { Authorization: 'Bearer ' + firstToken },
    })
    assert.equal(doh.status, 200)
    assert.deepEqual(Buffer.from(await doh.arrayBuffer()).subarray(-4), address)
    console.log('Fresh dashboard, local record, TCP block and DoH device OK')
  }
  const initial: unknown = await (await api('config')).json()
  assert.ok(
    initial &&
      typeof initial === 'object' &&
      'revision' in initial &&
      typeof initial.revision === 'number' &&
      'historyHours' in initial,
  )
  assert.equal(initial.historyHours, 0)
  const local = query('printer.test')

  const settings = {
    revision: initial.revision,
    profiles: [
      {
        id: 'home',
        name: 'Home',
        ads: true,
        trackers: true,
        parental: true,
        allow: [],
        block: ['blocked.example.org'],
        records: [{ name: 'printer.test', type: 'A', value: '10.0.0.42' }],
      },
    ],
    devices: [
      {
        id: 'desk',
        name: 'Desk',
        profileId: 'home',
        tokenHash: createHash('sha256').update(token).digest('hex'),
      },
    ],
    clients: [{ ip: host, profileId: 'home' }],
    historyHours: 1,
  }
  console.log('Saving config')
  const saved = await api('config', 'PUT', settings)
  if (!saved.ok) {
    throw Error('config PUT ' + saved.status + ' ' + (await saved.text()))
  }
  const conflict = await api('config', 'PUT', {
    ...settings,
    clients: [],
    historyHours: 0,
  })
  assert.equal(conflict.status, 409)
  assert.deepEqual((await udp(local)).subarray(-4), Buffer.from([10, 0, 0, 42]))
  const large = query('large.example.org')
  assert.ok((await udp(large))[2] & 2)
  const full = await tcp(large)
  assert.equal(full[2] & 2, 0)
  assert.equal(full.readUInt16BE(6), 40)
  console.log('UDP/TCP loopback', port, 'deny, local A, TC and TCP retry OK')
  const q = query('ok.example.org')
  const headers = {
    Authorization: 'Bearer ' + token,
    'Content-Type': 'application/dns-message',
    Accept: 'application/dns-message',
  }
  assert.equal(
    (
      await fetch(base + '/dns-query', {
        method: 'POST',
        body: q,
        headers: { 'Content-Type': headers['Content-Type'] },
      })
    ).status,
    401,
  )
  const post = await fetch(base + '/dns-query', {
    method: 'POST',
    body: q,
    headers,
  })
  assert.equal(post.status, 200)
  assert.deepEqual(Buffer.from(await post.arrayBuffer()).subarray(-4), Buffer.from([192, 0, 2, 1]))
  q[0] = 33
  const get = await fetch(base + '/dns-query?dns=' + q.toString('base64url'), {
    headers,
  })
  assert.equal(get.status, 200)
  assert.equal(new Uint8Array(await get.arrayBuffer())[0], 33)
  await udp(query('sub.blocked.example.org'))
  // Metrics are persisted asynchronously via ctx.waitUntil.
  let stats: Stats | undefined
  for (let attempt = 0; attempt < 30; attempt++) {
    stats = await getStats()
    if (stats.blocked && stats.cached + stats.forwarded + stats.local + stats.blocked >= 6) {
      break
    }
    await delay(100)
  }
  assert.ok(stats?.blocked && stats.cached && stats.forwarded && stats.local, JSON.stringify(stats))
  assert.ok(await historyLength())
  assert.ok((await api('history', 'DELETE')).ok)
  assert.equal(await historyLength(), 0)
  console.log('HTTP loopback', http, 'admin, DoH auth/POST/GET, D1, stats and history OK', stats)
  const edns = Buffer.concat([large, Buffer.from([0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0])])
  edns[11] = 1
  const extended = await udp(edns)
  assert.equal(extended[2] & 2, 0)
  assert.equal(extended.readUInt16BE(6), 40)
  assert.deepEqual(extended.subarray(-11), Buffer.from([0, 0, 41, 4, 175, 0, 0, 0, 0, 0, 0]))
  await burst(local, 30)
  if (checkBrowser) {
    await (await import('./dashboard')).checkDashboard(base, admin)
    for (const source of ['filtersheroes', 'stevenblack', 'hagezi', 'extra']) {
      const blocked = query('www.1.' + source + '.example.org')
      assert.equal((await udp(blocked))[3] & 15, 3)
      assert.equal((await tcp(blocked))[3] & 15, 3)
      const response = await fetch(base + '/dns-query', { method: 'POST', body: blocked, headers })
      assert.equal(new Uint8Array(await response.arrayBuffer())[3] & 15, 3)
    }
    console.log('Dashboard subscriptions blocked three feeds and a custom URL over UDP, TCP and DoH')
    assert.equal((await udp(query('tracker15.example')))[3] & 15, 3)
    assert.deepEqual((await tcp(query('alias.home.arpa'))).subarray(-4), Buffer.from([10, 1, 2, 3]))
    assert.deepEqual((await udp(query('office.home.arpa'))).subarray(-4), Buffer.from([10, 1, 2, 3]))
  }
} finally {
  if (child?.pid && child.exitCode === null) {
    process.kill(-child.pid, 'SIGTERM')
    await Promise.race([once(child, 'exit'), delay(2000)])
  }
  rmSync(tmp, { recursive: true, force: true })
}
