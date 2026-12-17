import { listSources, matchesSource, parseList, refreshSource, refreshDue } from '../src/blocklists'
import { resolve } from '../src/resolver'
import { isUint8Array } from 'node:util/types'
import { Buffer } from 'node:buffer'
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'
import type { SQLInputValue } from 'node:sqlite'
import { mock, test } from 'node:test'
import { authorizeClient, cleanup, handleHttp } from '../src/api'
import { HISTORY_ROWS, record, accessByToken } from '../src/store'
import type { Config, Env } from '../src/contracts'

const ADMIN = 'a'.repeat(32)
const TOKEN = randomBytes(32).toString('hex')
const TOKEN_HASH = createHash('sha256').update(TOKEN).digest('hex')

class Statement {
  constructor(
    readonly db: TestD1,
    readonly sql: string,
    readonly args: Array<SQLInputValue> = [],
  ) {}
  bind(...args: Array<SQLInputValue>) {
    return new Statement(this.db, this.sql, args)
  }
  execute() {
    this.db.calls++
    if (this.db.broken) {
      throw new Error('database is down')
    }
    // node:sqlite rows have a null prototype; D1 rows are plain objects.
    return this.db.sqlite
      .prepare(this.sql)
      .all(...this.args)
      .map((row) => ({ ...row }))
  }
  async all() {
    return { results: this.execute() }
  }
  async run() {
    return { results: this.execute() }
  }
  async first() {
    return this.execute()[0] ?? null
  }
}

/** The part of D1 the store uses, on a real SQLite database. */
class TestD1 {
  sqlite = new DatabaseSync(':memory:')
  calls = 0
  broken = false
  constructor() {
    this.sqlite.exec('PRAGMA foreign_keys = ON')
    const dir = new URL('../migrations/', import.meta.url)
    for (const migration of readdirSync(dir)
      .filter((name) => name.endsWith('.sql'))
      .sort()) {
      this.sqlite.exec(readFileSync(new URL(migration, dir), 'utf8'))
    }
  }
  prepare(sql: string) {
    return new Statement(this, sql)
  }
  async batch(statements: Array<Statement>) {
    this.sqlite.exec('BEGIN')
    try {
      const results = statements.map((statement) => ({ results: statement.execute() }))
      this.sqlite.exec('COMMIT')
      return results
    } catch (error) {
      this.sqlite.exec('ROLLBACK')
      throw error
    }
  }
}

function setup(admin: string | undefined = ADMIN) {
  const db = new TestD1()
  // The SQLite adapter implements the D1 subset exercised by the Worker.
  const env: Env = {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion, quality/no-chained-type-assertions -- Test-only partial D1 adapter.
    DB: db as unknown as D1Database,
    ADMIN_TOKEN: admin,
    ASSETS: { fetch: async () => new Response('asset') },
  }
  const ip = `2001:db8:${randomBytes(2).toString('hex')}::${randomBytes(2).toString('hex')}:${randomBytes(2).toString('hex')}`
  const call = (
    method: string,
    path: string,
    options: { token?: string; body?: unknown; type?: string } = {},
  ) => {
    const payload = isUint8Array(options.body)
      ? Uint8Array.from(options.body)
      : typeof options.body === 'string'
        ? options.body
        : JSON.stringify(options.body)
    return handleHttp(
      new Request(`https://dns.test${path}`, {
        method,
        headers: {
          'CF-Connecting-IP': ip,
          ...(options.token === undefined ? undefined : { Authorization: `Bearer ${options.token}` }),
          ...(options.body === undefined
            ? undefined
            : { 'Content-Type': options.type ?? 'application/json' }),
        },
        body: payload,
      }),
      env,
    )
  }
  const admin_ = (method: string, path: string, body?: unknown) => {
    if (method === 'PUT' && path === '/api/config') {
      const { revision } = db.sqlite.prepare('SELECT revision FROM settings').get()!
      body = { revision, ...(typeof body === 'object' ? body : undefined) }
    }
    return call(method, path, { token: ADMIN, body })
  }
  return { db, env, call, admin: admin_ }
}

function config(changes: Partial<Config> = {}): Config {
  return {
    profiles: [
      {
        id: 'home',
        name: 'Home',
        ads: false,
        trackers: false,
        parental: false,
        allow: [],
        block: ['blocked.example'],
        records: [{ name: 'nas.example', type: 'A', value: '192.0.2.7' }],
      },
    ],
    devices: [{ id: 'phone', name: 'Phone', profileId: 'home', tokenHash: TOKEN_HASH }],
    clients: [{ ip: '203.0.113.9', profileId: 'home' }],
    historyHours: 0,
    ...changes,
  }
}

function query(name: string, type = 1): Uint8Array {
  const header = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
  const labels = name.split('.').flatMap((part) => [part.length, ...Buffer.from(part)])
  return Uint8Array.from([...header, ...labels, 0, 0, type, 0, 1])
}

const dns = { type: 'application/dns-message' }
const count = (db: TestD1, table: string) => db.sqlite.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get()!.n

void test('other paths are served by the assets binding', async () => {
  assert.equal(await (await setup().call('GET', '/')).text(), 'asset')
})

void test('admin endpoints need the token', async () => {
  const { call } = setup()
  for (const path of ['/api/config', '/api/stats', '/api/history', '/api/nope']) {
    assert.equal((await call('GET', path)).status, 401)
    assert.equal((await call('GET', path, { token: `${ADMIN}x` })).status, 401)
  }
  assert.equal((await call('GET', '/api/config', { token: ADMIN })).status, 200)
})

void test('an unusable admin secret is a setup error, not a rejected login', async () => {
  for (const token of ['with space' + ADMIN, 'é' + ADMIN]) {
    assert.equal((await setup(token).call('GET', '/api/config')).status, 503)
  }
})

void test('a missing or short admin token disables the admin endpoints', async () => {
  for (const token of ['', 'a'.repeat(31)]) {
    assert.equal((await setup(token).call('GET', '/api/config', { token })).status, 503)
  }
})

void test('repeated admin failures are throttled, without locking out an authenticated administrator', async () => {
  const { call } = setup()
  for (let i = 0; i < 20; i++) {
    assert.equal((await call('GET', '/api/stats', { token: 'wrong' })).status, 401)
  }
  assert.equal((await call('GET', '/api/stats', { token: ADMIN })).status, 200)
  const response = await call('GET', '/api/stats', { token: 'wrong' })
  assert.equal(response.status, 429)
  assert.equal(response.headers.get('Retry-After'), '60')
})

void test('unknown admin paths and methods', async () => {
  const { admin } = setup()
  assert.equal((await admin('GET', '/api/nope')).status, 404)
  const response = await admin('DELETE', '/api/config')
  assert.equal(response.status, 405)
  assert.equal(response.headers.get('Allow'), 'GET, PUT')
})

void test('a fresh install has a default profile, no access and no history', async () => {
  const fresh: Config = await (await setup().admin('GET', '/api/config')).json()
  assert.deepEqual(
    fresh.profiles.map((profile) => profile.id),
    ['default'],
  )
  assert.equal(fresh.profiles[0].name, 'Default')
  assert.deepEqual([fresh.devices, fresh.clients, fresh.historyHours], [[], [], 0])
})

void test('config round-trips in order and can be replaced', async () => {
  const { admin } = setup()
  const first = config()
  first.profiles.unshift({ ...first.profiles[0], id: 'zeta', name: 'O\'Brien "é"' })
  const saved = await admin('PUT', '/api/config', first)
  assert.equal(saved.status, 200)
  assert.deepEqual(await saved.json(), { ...first, revision: 1 })
  assert.deepEqual(await (await admin('GET', '/api/config')).json(), { ...first, revision: 1 })

  const empty = { profiles: [], devices: [], clients: [], historyHours: 0 }
  assert.equal((await admin('PUT', '/api/config', empty)).status, 200)
  assert.deepEqual(await (await admin('GET', '/api/config')).json(), { ...empty, revision: 2 })
})

void test('a rejected config changes nothing', async () => {
  const { admin, call } = setup()
  await admin('PUT', '/api/config', config())
  const bad = await admin(
    'PUT',
    '/api/config',
    config({ clients: [{ ip: '203.0.113.0/24', profileId: 'home' }] }),
  )
  assert.equal(bad.status, 400)
  assert.match((await bad.json()).error, /^clients\[0\]\.ip /)
  assert.equal((await call('PUT', '/api/config', { token: ADMIN, body: '{' })).status, 400)
  assert.equal(
    (await call('PUT', '/api/config', { token: ADMIN, body: '{}', type: 'text/plain' })).status,
    415,
  )
  assert.equal(
    (await call('PUT', '/api/config', { token: ADMIN, body: ' '.repeat(1024 * 1024 + 1) })).status,
    413,
  )
  assert.deepEqual(await (await admin('GET', '/api/config')).json(), { ...config(), revision: 1 })
})

void test('DoH answers POST and GET for a known device', async () => {
  const { admin, call } = setup()
  await admin('PUT', '/api/config', config())
  const body = query('nas.example')
  const post = await call('POST', '/dns-query', { token: TOKEN, body, ...dns })
  assert.equal(post.status, 200)
  assert.equal(post.headers.get('Content-Type'), 'application/dns-message')
  assert.equal(post.headers.get('Cache-Control'), 'no-store')
  const wire = Buffer.from(await post.arrayBuffer())
  assert.deepEqual([...wire.subarray(0, 2)], [0x12, 0x34])
  assert.deepEqual([...wire.subarray(-4)], [192, 0, 2, 7])

  const get = await call('GET', `/dns-query?dns=${Buffer.from(body).toString('base64url')}`, { token: TOKEN })
  assert.equal(get.status, 200)
  assert.deepEqual(Buffer.from(await get.arrayBuffer()), wire)
})

void test('DoH rejects malformed requests', async () => {
  const { admin, call } = setup()
  await admin('PUT', '/api/config', config())
  const status = async (...args: Parameters<typeof call>) => (await call(...args)).status
  assert.equal(await status('GET', '/dns-query', { token: TOKEN }), 400)
  assert.equal(await status('GET', '/dns-query?dns=AA%3D%3D', { token: TOKEN }), 400)
  assert.equal(await status('GET', '/dns-query?dns=AAAA', { token: TOKEN }), 400)
  assert.equal(await status('GET', `/dns-query?dns=${'A'.repeat(8000)}`, { token: TOKEN }), 414)
  assert.equal(
    await status('POST', '/dns-query', { token: TOKEN, body: query('a.example'), type: 'text/plain' }),
    415,
  )
  assert.equal(await status('POST', '/dns-query', { token: TOKEN, body: new Uint8Array(4097), ...dns }), 413)
  assert.equal(await status('POST', '/dns-query', { token: TOKEN, body: new Uint8Array(0), ...dns }), 400)
  assert.equal(await status('PUT', '/dns-query', { token: TOKEN, body: query('a.example'), ...dns }), 405)
})

void test('DoH refuses unknown devices, the admin token and allowlisted IPs without a token', async () => {
  const { admin, call } = setup()
  await admin('PUT', '/api/config', config())
  for (const token of [undefined, ADMIN, TOKEN_HASH, randomBytes(32).toString('hex')]) {
    assert.equal(
      (await call('POST', '/dns-query', { token, body: query('nas.example'), ...dns })).status,
      401,
    )
  }
})

void test('floods of unknown credentials do not each reach the database', async () => {
  const { db, env, admin, call } = setup()
  await admin('PUT', '/api/config', config())
  await authorizeClient(env, '198.51.100.1', 'udp')
  const before = db.calls
  for (let i = 0; i < 50; i++) {
    assert.equal(await authorizeClient(env, `198.51.100.${i}`, 'udp'), null)
    assert.equal(
      (await call('GET', '/dns-query?dns=AAAA', { token: randomBytes(32).toString('hex') })).status,
      401,
    )
  }
  assert.equal(db.calls, before)
})

void test('removing a device takes effect on its next query', async () => {
  const { db, admin, call } = setup()
  await admin('PUT', '/api/config', config())
  const ask = async () =>
    (await call('POST', '/dns-query', { token: TOKEN, body: query('nas.example'), ...dns })).status
  assert.equal(await ask(), 200)
  // Straight to SQL, as if another isolate had saved the config.
  db.sqlite.exec('DELETE FROM devices')
  assert.equal(await ask(), 401)
})

void test('a device is rate limited', async () => {
  const { admin, call } = setup()
  const token = randomBytes(32).toString('hex')
  const tokenHash = createHash('sha256').update(token).digest('hex')
  await admin(
    'PUT',
    '/api/config',
    config({ devices: [{ id: 'd', name: 'D', profileId: 'home', tokenHash }] }),
  )
  const ask = async () =>
    (await call('POST', '/dns-query', { token, body: query('nas.example'), ...dns })).status
  for (let i = 0; i < 1200; i++) {
    assert.equal(await ask(), 200)
  }
  assert.equal(await ask(), 429)
})

void test('plain DNS is denied unless the exact address is allowlisted', async () => {
  const { env, admin } = setup()
  assert.equal(await authorizeClient(env, '203.0.113.9', 'udp'), null)
  await admin(
    'PUT',
    '/api/config',
    config({
      clients: [
        { ip: '203.0.113.9', profileId: 'home' },
        { ip: '2001:DB8:0:0::1', profileId: 'home' },
      ],
    }),
  )
  for (const ip of ['203.0.113.8', '203.0.113.90', '2001:db8::2', '', 'unknown', '203.0.113.9:53']) {
    assert.equal(await authorizeClient(env, ip, 'udp'), null, ip)
  }
  for (const ip of ['203.0.113.9', '::ffff:203.0.113.9', '2001:db8::1']) {
    const exchange = await authorizeClient(env, ip, 'tcp')
    const reply = await exchange!(query('nas.example'))
    assert.deepEqual([...reply!.subarray(-4)], [192, 0, 2, 7], ip)
  }
})

void test('plain DNS fails closed when the database is down', async () => {
  const { db, env, admin, call } = setup()
  await admin('PUT', '/api/config', config())
  db.broken = true
  assert.equal(await authorizeClient(env, '203.0.113.9', 'udp'), null)
  const response = await call('GET', '/dns-query?dns=AAAA', { token: TOKEN })
  assert.equal(response.status, 503)
  assert.doesNotMatch(await response.text(), /down/)
})

void test('an answer survives a failure to record it', async () => {
  const { db, env, admin } = setup()
  await admin('PUT', '/api/config', config())
  const exchange = await authorizeClient(env, '203.0.113.9', 'udp')
  db.broken = true
  assert.ok(await exchange!(query('nas.example')))
})

void test('an exchange drops invalid queries and loses access when revoked', async (t) => {
  const { env, admin } = setup()
  await admin('PUT', '/api/config', config())
  const exchange = (await authorizeClient(env, '203.0.113.9', 'tcp'))!
  assert.equal(await exchange(new Uint8Array(5)), null)
  assert.ok(await exchange(query('nas.example')))
  await admin('PUT', '/api/config', config({ clients: [] }))
  mock.timers.enable({ apis: ['Date'], now: Date.now() + 11_000 })
  t.after(() => mock.timers.reset())
  assert.equal(await exchange(query('nas.example')), null)
})

void test('stats count decisions while history stays off by default', async () => {
  const { db, env, admin, call } = setup()
  await admin('PUT', '/api/config', config())
  await call('POST', '/dns-query', { token: TOKEN, body: query('nas.example'), ...dns })
  await call('POST', '/dns-query', { token: TOKEN, body: query('blocked.example'), ...dns })
  await (await authorizeClient(env, '203.0.113.9', 'udp'))!(query('blocked.example'))
  assert.deepEqual(await (await admin('GET', '/api/stats')).json(), {
    blocked: 2,
    local: 1,
    cached: 0,
    forwarded: 0,
    error: 0,
  })
  assert.equal(count(db, 'history'), 0)
})

void test('history is newest first, holds no identity and can be cleared', async () => {
  const { db, env, admin, call } = setup()
  await admin('PUT', '/api/config', config({ historyHours: 1 }))
  await call('POST', '/dns-query', { token: TOKEN, body: query('nas.example'), ...dns })
  await (await authorizeClient(env, '203.0.113.9', 'udp'))!(query('blocked.example'))
  const { entries }: { entries: Array<{ name: string; time: number }> } = await (
    await admin('GET', '/api/history')
  ).json()
  assert.deepEqual(
    entries.map(({ time, ...rest }) => rest),
    [
      { name: 'blocked.example', type: 1, decision: 'blocked', transport: 'udp', profileId: 'home' },
      { name: 'nas.example', type: 1, decision: 'local', transport: 'doh', profileId: 'home' },
    ],
  )
  assert.ok(entries.every(({ time }) => Math.abs(Date.now() - time) < 10_000))
  const stored = JSON.stringify(db.sqlite.prepare('SELECT * FROM history').all())
  for (const identity of ['203.0.113.9', 'phone', TOKEN, TOKEN_HASH]) {
    assert.ok(!stored.includes(identity))
  }

  assert.equal((await admin('DELETE', '/api/history')).status, 200)
  assert.equal(count(db, 'history'), 0)
})

void test('expired history is hidden at once and deleted by cleanup', async () => {
  const { db, env, admin } = setup()
  await admin('PUT', '/api/config', config({ historyHours: 2 }))
  const insert = db.sqlite.prepare(`INSERT INTO history (time, name, type, decision, transport, profile_id)
    VALUES (?, ?, 1, 'local', 'doh', 'home')`)
  insert.run(Date.now() - 3 * 3_600_000, 'old.example')
  insert.run(Date.now() - 3_600_000, 'recent.example')
  const { entries }: { entries: Array<{ name: string; time: number }> } = await (
    await admin('GET', '/api/history')
  ).json()
  assert.deepEqual(
    entries.map((entry) => entry.name),
    ['recent.example'],
  )
  assert.equal(count(db, 'history'), 2)
  await cleanup(env)
  assert.equal(count(db, 'history'), 1)
})

void test('turning history off deletes it, and a query already in flight adds nothing', async () => {
  const { db, env, admin } = setup()
  await admin('PUT', '/api/config', config({ historyHours: 1 }))
  const exchange = (await authorizeClient(env, '203.0.113.9', 'tcp'))!
  await exchange(query('nas.example'))
  assert.equal(count(db, 'history'), 1)
  await admin('PUT', '/api/config', config({ historyHours: 0 }))
  assert.equal(count(db, 'history'), 0)
  await exchange(query('nas.example'))
  assert.equal(count(db, 'history'), 0)
})

void test('history has a hard row cap', async () => {
  const { db, env, admin } = setup()
  await admin('PUT', '/api/config', config({ historyHours: 1 }))
  db.sqlite.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ${HISTORY_ROWS})
    INSERT INTO history (time, name, type, decision, transport, profile_id)
    SELECT ${Date.now()}, 'x.example', 1, 'local', 'doh', 'home' FROM n`)
  await record(
    env.DB,
    { profile: config().profiles[0], historyHours: 1, historyEpoch: 0 },
    { wire: new Uint8Array(), name: 'new.example', type: 1, decision: 'local' },
    'doh',
  )
  assert.equal(count(db, 'history'), HISTORY_ROWS)
  assert.equal(
    db.sqlite.prepare('SELECT name FROM history ORDER BY id DESC LIMIT 1').get()?.name,
    'new.example',
  )
  const { entries }: { entries: Array<{ name: string; time: number }> } = await (
    await admin('GET', '/api/history')
  ).json()
  assert.equal(entries.length, 500)
})

void test('stale saves cannot restore a revoked device or re-enable history', async () => {
  const { admin, call } = setup()
  const first = config({ historyHours: 1 })
  assert.equal((await call('PUT', '/api/config', { token: ADMIN, body: first })).status, 428)
  await admin('PUT', '/api/config', first)
  const stale = await (await admin('GET', '/api/config')).json()
  await admin('PUT', '/api/config', config({ devices: [] }))
  assert.equal((await admin('PUT', '/api/config', stale)).status, 409)
  assert.deepEqual(await (await admin('GET', '/api/config')).json(), {
    ...config({ devices: [] }),
    revision: 2,
  })
})

void test('extending retention cannot recover expired history before cron', async () => {
  const { db, admin } = setup()
  await admin('PUT', '/api/config', config({ historyHours: 1 }))
  db.sqlite
    .prepare(
      "INSERT INTO history(time,name,type,decision,transport,profile_id) VALUES (?, 'old.example', 1, 'local','udp','home')",
    )
    .run(Date.now() - 61 * 60_000)
  await admin('PUT', '/api/config', config({ historyHours: 24 }))
  assert.equal(count(db, 'history'), 0)
})
void test('reject duplicate record name and type after normalization', async () => {
  const { admin } = setup()
  const c = config()
  c.profiles[0].records.push({ name: 'NAS.EXAMPLE.', type: 'A', value: '10.0.0.1' })
  assert.equal((await admin('PUT', '/api/config', c)).status, 400)
})

void test('DoH carries DNS refusal, bad version and format errors on the wire', async () => {
  const { admin, call } = setup()
  await admin('PUT', '/api/config', config())
  const refused = query('a.example')
  refused[refused.length - 1] = 3
  const badvers = Uint8Array.from([...query('a.example'), 0, 0, 41, 4, 176, 0, 1, 0, 0, 0, 0])
  badvers[11] = 1
  for (const [body, code] of [
    [refused, 5],
    [badvers, 16],
    [query('a.example', 252), 4],
    [new Uint8Array(12), 1],
  ] as const) {
    const response = await call('POST', '/dns-query', { token: TOKEN, body, ...dns })
    assert.equal(response.status, 200)
    assert.equal(response.headers.get('Content-Type'), dns.type)
    const wire = new Uint8Array(await response.arrayBuffer())
    assert.equal((wire[3] & 15) + (wire[11] ? wire.at(-6)! * 16 : 0), code)
  }
})

void test('unsupported questions consume the plain DNS quota and respect revocation', async (t) => {
  const { admin, env } = setup()
  const clients = [
    { ip: '192.0.2.240', profileId: 'home' },
    { ip: '192.0.2.241', profileId: 'home' },
  ]
  await admin('PUT', '/api/config', config({ clients }))
  const udp = (await authorizeClient(env, clients[0].ip, 'udp'))!
  const tcp = (await authorizeClient(env, clients[1].ip, 'tcp'))!
  const unsupported = query('a.example', 252)
  for (let i = 0; i < 1200; i++) {
    assert.ok(await udp(unsupported))
  }
  assert.equal(await udp(unsupported), null)
  assert.ok(await tcp(unsupported))
  await admin('PUT', '/api/config', config({ clients: [] }))
  mock.timers.enable({ apis: ['Date'], now: Date.now() + 11_000 })
  t.after(() => mock.timers.reset())
  assert.equal(await tcp(unsupported), null)
})

void test('UDP relay failure requests a TCP retry without masking a TCP failure', async (t) => {
  const { admin, env } = setup()
  await admin('PUT', '/api/config', config())
  const udp = (await authorizeClient(env, '203.0.113.9', 'udp'))!
  const tcp = (await authorizeClient(env, '203.0.113.9', 'tcp'))!
  t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 409 }))
  const q = query('retry.example')
  const partial = (await udp(q))!
  assert.equal(partial[2] & 2, 2)
  assert.equal(partial[3] & 15, 0)
  assert.equal((await tcp(q))![3] & 15, 2)
})

void test('community sources accept only fixed IDs and require admin access', async () => {
  const { admin, call } = setup()
  const path = '/api/blocklists'
  assert.equal((await call('GET', path)).status, 401)
  assert.equal((await call('POST', path + '?source=kadhosts')).status, 401)
  assert.equal((await admin('POST', path + '?source=https://example.org')).status, 400)
  assert.equal((await admin('GET', path)).status, 200)
  for (const sources of [['unknown'], ['hagezi', 'hagezi'], true]) {
    const input = config()
    assert.equal(
      (await admin('PUT', '/api/config', { ...input, profiles: [{ ...input.profiles[0], sources }] })).status,
      400,
    )
  }
})

void test('hosts and plain-domain formats reject IPs, broad rules, local names and URLs', () => {
  const text =
    '# note\n127.0.0.1 localhost.localdomain\n0.0.0.0 Ads.Example.org # comment\r\n0.0.0.0 ads.example.org\n0.0.0.0 1.2.3.4\n0.0.0.0 com\n192.0.2.1 legit.example.org'
  for (const id of ['kadhosts', 'stevenblack'] as const) {
    assert.deepEqual([...parseList(id, text)], ['ads.example.org'])
  }
  assert.deepEqual(
    [...parseList('hagezi', 'bad.example.org\n*.com\nhttps://example.org\nlocalhost\n')],
    ['bad.example.org'],
  )
})

const sampleHosts = Array.from({ length: 15_001 }, (_, i) => '0.0.0.0 ' + i + '.listed.example.org').join(
  '\n',
)
const validListResponse = async () => new Response(sampleHosts, { headers: { etag: '"one"' } })
void test('D1 snapshots are shared but filtering is opt-in, respects allowlists and survives failed updates', async () => {
  const { env, db, admin } = setup()
  const source = 'kadhosts'
  const name = 'sub.0.listed.example.org'

  await refreshSource(env.DB, source, validListResponse)
  const state = async () => (await listSources(env.DB)).find((item) => item.id === source)
  assert.equal((await state())?.domains, 15_001)
  assert.equal(await matchesSource(env.DB, [source], name), true)
  assert.equal(await matchesSource(env.DB, ['hagezi'], name), false)
  assert.equal(await matchesSource(env.DB, [source], 'x0.listed.example.org'), false)
  assert.equal(await matchesSource(env.DB, [source], String.raw`x\.0.listed.example.org`), false)
  const profile = config().profiles[0]
  const wire = query(name)
  wire[2] = 0
  assert.equal((await resolve(wire, profile, undefined, env.DB)).decision, 'error')
  profile.sources = [source]
  assert.equal((await resolve(wire, profile, undefined, env.DB)).decision, 'blocked')
  profile.allow = ['listed.example.org']
  assert.equal((await resolve(wire, profile, undefined, env.DB)).decision, 'error')
  profile.records = [{ name, type: 'A', value: '192.0.2.6' }]
  assert.equal((await resolve(wire, profile, undefined, env.DB)).decision, 'local')
  assert.equal((await admin('PUT', '/api/config', config({ profiles: [profile] }))).status, 200)
  let etag = null
  await refreshSource(env.DB, source, async (_, init) => {
    etag = new Headers(init?.headers).get('If-None-Match')
    return new Response(null, { status: 304 })
  })
  assert.equal(etag, '"one"')
  assert.equal((await state())?.failed, false)
  for (const bad of [
    new Response('0.0.0.0 truncated.example.org'),
    new Response('redirect', { status: 302 }),
    new Response('fail', { status: 500 }),
    new Response(sampleHosts, { headers: { 'content-length': '99999999' } }),
  ]) {
    await refreshSource(env.DB, source, async () => bad)
    assert.equal((await state())?.failed, true)
    assert.equal(await matchesSource(env.DB, [source], name), true)
  }
  db.sqlite.exec(
    "CREATE TRIGGER stop_refresh BEFORE INSERT ON blocklist_buckets BEGIN SELECT RAISE(ABORT, 'test failure'); END",
  )
  await refreshSource(env.DB, source, validListResponse)
  assert.equal((await state())?.failed, true)
  assert.equal(await matchesSource(env.DB, [source], name), true)
})

void test('scheduled checks only fetch subscribed, due sources and skip overlapping downloads', async (t) => {
  const { admin, env } = setup()
  const download = t.mock.method(globalThis, 'fetch', async () => new Response(sampleHosts))
  await refreshDue(env.DB)
  assert.equal(download.mock.callCount(), 0)
  const input = config()
  input.profiles[0].sources = ['kadhosts']
  assert.equal((await admin('PUT', '/api/config', input)).status, 200)
  await Promise.all([refreshDue(env.DB), refreshDue(env.DB)])
  await refreshDue(env.DB)
  assert.equal(download.mock.callCount(), 1)
  assert.equal(await matchesSource(env.DB, ['kadhosts'], '0.listed.example.org'), true)
})

void test('clearing or cycling the log rejects delayed writes from the prior logging session', async () => {
  const { admin, env, db } = setup()
  await admin('PUT', '/api/config', config({ historyHours: 1 }))
  for (const action of ['clear', 'cycle']) {
    const access = await accessByToken(env.DB, TOKEN_HASH)
    assert.ok(access)
    if (action === 'clear') {
      assert.equal((await admin('DELETE', '/api/history')).status, 200)
    } else {
      await admin('PUT', '/api/config', config({ historyHours: 0 }))
      await admin('PUT', '/api/config', config({ historyHours: 1 }))
    }
    await record(
      env.DB,
      access,
      { wire: new Uint8Array(), name: 'old.example', type: 1, decision: 'local' },
      'doh',
    )
    assert.equal(count(db, 'history'), 0)
    const fresh = await accessByToken(env.DB, TOKEN_HASH)
    assert.ok(fresh)
    await record(
      env.DB,
      fresh,
      { wire: new Uint8Array(), name: 'new.example', type: 1, decision: 'local' },
      'doh',
    )
    assert.equal(count(db, 'history'), 1)
  }
})

void test('custom URLs require safe public hosts, known IDs and valid bounded policies', async () => {
  const { admin } = setup()
  const id = 'custom-' + '0'.repeat(32)
  for (const url of [
    'http://raw.githubusercontent.com/org/list',
    'https://127.0.0.1/',
    'https://raw.githubusercontent.com@localhost/file',
    'https://gitlab.com:444/a',
    'https://gitlab.com/path?token=x',
    'https://gitlab.com.evil.com/list',
    'https://gitlab.com/../../file',
  ]) {
    assert.equal(
      (await admin('PUT', '/api/config', config({ customLists: [{ id, url, title: 'Custom' }] }))).status,
      400,
      url,
    )
  }
  const home = config().profiles[0]
  for (const change of [
    { sources: [id] },
    { mode: 'invalid' },
    { upstream: 'http://localhost' },
    { fallback: 'cloudflare' },
    { blockRegex: ['(?=bad)'] },
    { allowRegex: ['a{999}'] },
    { allowRegex: Array(17).fill('a') },
    { pauseUntil: Date.now() + 99_999_999 },
    { records: [{ name: 'a', type: 'CNAME', value: 'a' }] },
    { records: [{ name: 'a', type: 'CNAME', value: 'b' }] },
    { records: [...home.records, { name: 'nas.example', type: 'CNAME', value: 'nas.example' }] },
  ]) {
    assert.equal(
      (await admin('PUT', '/api/config', { ...config(), profiles: [{ ...home, ...change }] })).status,
      400,
      JSON.stringify(change),
    )
  }
})

void test('custom lists refresh, diagnose a matched suffix and purge snapshots on removal', async (t) => {
  const { admin, env, db, call } = setup()
  const id = 'custom-0123456789abcdef0123456789abcdef'
  const url = 'https://raw.githubusercontent.com/example/repo/main/list.txt'
  const input = config({ customLists: [{ id, title: 'Office', url }] })
  input.profiles[0].sources = [id]
  assert.equal((await admin('PUT', '/api/config', input)).status, 200)
  const download = t.mock.method(
    globalThis,
    'fetch',
    async () => new Response('0.0.0.0 bad.example.org\nother.example.org'),
  )
  assert.equal((await admin('POST', '/api/blocklists?source=' + id)).status, 200)
  assert.equal(download.mock.calls[0].arguments[0], url)
  assert.equal(await matchesSource(env.DB, [id], 'other.example.org'), true)
  assert.equal((await call('POST', '/api/lookup')).status, 401)
  const result = await admin('POST', '/api/lookup', {
    profileId: 'home',
    name: 'Sub.Bad.Example.org.',
    type: 1,
  })
  assert.deepEqual(await result.json(), {
    decision: 'blocked',
    reason: 'Community list',
    source: 'Office',
    rule: 'bad.example.org',
    rcode: 3,
    addresses: [],
  })
  assert.equal(count(db, 'history'), 0)
  assert.equal(db.sqlite.prepare('SELECT sum(count) AS n FROM stats').get()?.n, 0)
  assert.equal((await admin('PUT', '/api/config', config())).status, 200)
  assert.equal(count(db, 'blocklist_buckets'), 0)
  assert.equal((await admin('POST', '/api/blocklists?source=' + id)).status, 400)
})

void test('device totals are opt-in and cannot return after removal or opt-out', async () => {
  const { admin, env, call } = setup()
  const send = () => call('POST', '/dns-query', { token: TOKEN, body: query('blocked.example'), ...dns })
  const totals = async (): Promise<
    Array<{ device: string; total: number; blocked: number; errors: number }>
  > => {
    const data: Array<{ device: string; total: number; blocked: number; errors: number }> = await (
      await admin('GET', '/api/devices/stats')
    ).json()
    return data
  }
  assert.equal((await call('GET', '/api/devices/stats')).status, 401)
  await admin('PUT', '/api/config', config())
  await send()
  assert.deepEqual(await totals(), [])
  const active = config({ deviceStats: true })
  await admin('PUT', '/api/config', active)
  const stale = await accessByToken(env.DB, TOKEN_HASH)
  await send()
  assert.deepEqual(await totals(), [{ device: 'phone', total: 1, blocked: 1, errors: 0 }])
  await admin('PUT', '/api/config', config())
  await admin('PUT', '/api/config', active)
  await record(
    env.DB,
    stale!,
    { wire: query('nas.example'), type: 1, name: 'nas.example', decision: 'local' },
    'doh',
  )
  assert.deepEqual(await totals(), [])
  await send()
  await admin('PUT', '/api/config', { ...active, devices: [] })
  assert.deepEqual(await totals(), [])
})

void test('server-side log filters and cursor cover older entries and equal timestamps', async () => {
  const { admin, db } = setup()
  await admin('PUT', '/api/config', config({ historyHours: 1 }))
  const now = Date.now()
  const insert = db.sqlite.prepare(
    "INSERT INTO history(time,name,type,decision,transport,profile_id) VALUES(?,?,28,'blocked','tcp','home')",
  )
  for (let i = 0; i < 605; i++) {
    insert.run(now, (i < 102 ? 'old' : 'new') + i + '.example')
  }
  const filters = {
    text: 'OLD',
    profileId: 'home',
    transport: 'tcp',
    type: 28,
    from: now - 1,
    to: now,
    decision: 'blocked',
  }
  const first = await (await admin('POST', '/api/history', filters)).json()
  assert.equal(first.entries.length, 100)
  assert.equal(first.entries[0].name, 'old101.example')
  insert.run(now, 'old-late.example')
  const next: { entries: Array<{ name: string }>; cursor: string | null } = await (
    await admin('POST', '/api/history', { ...filters, cursor: first.cursor })
  ).json()
  assert.deepEqual(
    next.entries.map((e: { name: string }) => e.name),
    ['old1.example', 'old0.example'],
  )
  assert.equal(next.cursor, null)
  assert.equal((await admin('POST', '/api/history', { cursor: 'bad' })).status, 400)
  for (const change of [
    { profileId: 'other' },
    { transport: 'doh' },
    { type: 1 },
    { to: now - 1 },
    { decision: 'local' },
  ]) {
    assert.deepEqual(
      (await (await admin('POST', '/api/history', { ...filters, ...change })).json()).entries,
      [],
    )
  }
})

void test('custom lists accept simple domain anchors without interpreting exception or cosmetic filters', () => {
  const id = 'custom-0123456789abcdef0123456789abcdef'
  assert.deepEqual(
    [
      ...parseList(
        id,
        '[Adblock Plus]\n! title\n||sample.example.org^\n||partial.example.net^$script\nhttps://example.com/blog',
      ),
    ],
    ['sample.example.org'],
  )
  for (const bad of ['@@||example.org^', 'example.org##.banner', 'example.org#@#.ad']) {
    assert.throws(() => parseList(id, bad))
  }
})

void test('a changed list URL removes old matches and a stale revision cannot remove its replacement', async () => {
  const { admin, env } = setup()
  const id = 'custom-0123456789abcdef0123456789abcdef'
  const list = { id, title: 'Test', url: 'https://adaway.org/hosts.txt' }
  const original = config({ customLists: [list] })
  const next = config({ customLists: [{ ...list, url: 'https://small.oisd.nl' }] })
  assert.equal((await admin('PUT', '/api/config', original)).status, 200)
  await refreshSource(env.DB, id, async () => new Response('old.example.net'))
  assert.equal(await matchesSource(env.DB, [id], 'old.example.net'), true)
  assert.equal((await admin('PUT', '/api/config', next)).status, 200)
  assert.equal(await matchesSource(env.DB, [id], 'old.example.net'), false)
  await refreshSource(env.DB, id, async () => new Response('new.example.net'))
  assert.equal((await admin('PUT', '/api/config', { ...original, revision: 1 })).status, 409)
  assert.equal(await matchesSource(env.DB, [id], 'new.example.net'), true)
})
