import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile, readdir } from 'node:fs/promises'
import { test } from 'node:test'
import {
  backup,
  restore,
  ApiError,
  ChangeError,
  LIMITS as uiLIMITS,
  addClient,
  addDevice,
  addProfile,
  addRecord,
  addRules,
  createApi,
  createStore,
  filterHistory,
  historyDomain,
  isAdminToken,
  newId,
  newProfile,
  normalizeDomain,
  normalizeIp,
  parseDomains,
  randomToken,
  removeProfile,
  sha256Hex,
  summarize,
  typeName,
} from '../public/lib.js'
import type { Config } from '../src/contracts'
import { LIMITS, canonicalIp, validateConfig } from '../src/validation'

const read = (name: string) => readFile(new URL(`../public/${name}`, import.meta.url), 'utf8')

const sample = (): Config => ({
  profiles: [
    { ...newProfile('Casa'), id: 'casa', allow: ['ok.com'], block: ['ruim.com'] },
    { ...newProfile('Crianças'), id: 'kids' },
  ],
  devices: [{ id: 'd1', name: 'Notebook', profileId: 'casa', tokenHash: 'a'.repeat(64) }],
  clients: [{ ip: '203.0.113.7', profileId: 'casa' }],
  historyHours: 24,
})

const json = (value: unknown, status = 200) => Response.json(value, { status })

void test('admin tokens need at least 32 visible ASCII characters', () => {
  assert.equal(isAdminToken('x'.repeat(31)), false)
  assert.equal(isAdminToken('x'.repeat(32)), true)
  assert.equal(isAdminToken('x'.repeat(31) + ' x'), false)
  assert.equal(isAdminToken('ç'.repeat(40)), false)
})

void test('device tokens are 64 hex characters and the server receives the SHA-256 digest of the text', async () => {
  const tokens = new Set(Array.from({ length: 50 }, () => randomToken()))
  assert.equal(tokens.size, 50)
  for (const token of tokens) {
    assert.match(token, /^[0-9a-f]{64}$/)
  }
  const [token] = tokens
  assert.equal(await sha256Hex(token), createHash('sha256').update(token).digest('hex'))
})

void test('normalizeDomain accepts pasted domains and rejects invalid input', () => {
  for (const [input, expected] of [
    ['Exemplo.COM.', 'exemplo.com'],
    ['*.ads.exemplo.com', 'ads.exemplo.com'],
    ['https://www.exemplo.com:8443/a?b#c', 'www.exemplo.com'],
    ['Ação.com.br', new URL('http://ação.com.br').hostname],
    ['_dmarc.exemplo.com', '_dmarc.exemplo.com'],
    ['nas', 'nas'],
  ]) {
    assert.equal(normalizeDomain(input), expected)
  }
  for (const input of [
    '',
    '.',
    'a..b',
    '-a.com',
    'a b.com',
    '1.2.3.4',
    'a@b.com',
    '||ads.com^',
    `${'a'.repeat(64)}.com`,
    'a.'.repeat(130) + 'com',
  ]) {
    assert.equal(normalizeDomain(input), null, input)
  }
})

void test('parseDomains handles lines, commas, comments and hosts files', () => {
  assert.deepEqual(
    parseDomains('# lista\n0.0.0.0 ads.com track.com # nota\n::1 c.com\na.com, b.com\na.com\n\nruim..com\n'),
    {
      valid: ['ads.com', 'track.com', 'c.com', 'a.com', 'b.com'],
      invalid: ['ruim..com'],
    },
  )
})

void test('normalizeIp agrees with the server', () => {
  for (const ip of [
    '203.0.113.7',
    '2001:DB8:0:0::1',
    '::ffff:192.0.2.1',
    '256.1.1.1',
    '01.2.3.4',
    '1.2.3',
    '1.2.3.4.',
    '10.0.0.0/8',
    'fe80::1%eth0',
    '::g',
    '',
  ]) {
    assert.equal(normalizeIp(ip), canonicalIp(ip), ip)
  }
  assert.equal(normalizeIp('2001:DB8:0:0::1'), '2001:db8::1')
})

void test('dashboard limits match server limits', () => {
  assert.deepEqual(uiLIMITS, { ...LIMITS })
})

void test('new rules remove exact matches from the opposite list', () => {
  const config = sample()
  addRules(config, 'casa', 'allow', ['ruim.com', 'novo.com'])
  assert.deepEqual(config.profiles[0].allow, ['novo.com', 'ok.com', 'ruim.com'])
  assert.deepEqual(config.profiles[0].block, [])
  assert.throws(() => addRules(config, 'sumiu', 'allow', ['a.com']), ChangeError)
})

void test('local records are valid and unique per name and type', () => {
  const config = sample()
  addRecord(config, 'casa', { name: 'NAS.lan', type: 'A', value: ' 192.168.1.10 ' })
  addRecord(config, 'casa', { name: 'nas.lan', type: 'AAAA', value: 'FD00:0::10' })
  assert.deepEqual(config.profiles[0].records, [
    { name: 'nas.lan', type: 'A', value: '192.168.1.10' },
    { name: 'nas.lan', type: 'AAAA', value: 'fd00::10' },
  ])
  for (const record of [
    { name: 'nas.lan', type: 'A', value: '192.168.1.11' },
    { name: 'tv.lan', type: 'A', value: 'fd00::1' },
    { name: 'tv.lan', type: 'AAAA', value: '192.168.1.1' },
    { name: '..', type: 'A', value: '192.168.1.1' },
  ]) {
    assert.throws(() => addRecord(config, 'casa', record), ChangeError)
  }
})

void test('profiles in use cannot be removed and duplicate IPs are refused', () => {
  const config = sample()
  assert.throws(() => removeProfile(config, 'casa'), ChangeError)
  removeProfile(config, 'kids')
  assert.deepEqual(
    config.profiles.map((p) => p.id),
    ['casa'],
  )
  assert.throws(() => addClient(config, '::ffff:203.0.113.7', 'casa'), ChangeError)
  assert.throws(() => addClient(config, '10.0.0.0/8', 'casa'), ChangeError)
})

void test('the server accepts configurations built by the dashboard', async () => {
  const config: Config = { profiles: [], devices: [], clients: [], historyHours: 0 }
  const profile = newProfile('Crianças')
  addProfile(config, profile)
  addRules(config, profile.id, 'block', parseDomains('ação.com\n_x.exemplo.com').valid)
  addRecord(config, profile.id, { name: 'nas.lan', type: 'AAAA', value: '::ffff:10.0.0.1' })
  addDevice(config, {
    id: newId(),
    name: 'TV',
    profileId: profile.id,
    tokenHash: await sha256Hex(randomToken()),
  })
  addClient(config, '2001:DB8::1', profile.id)
  assert.deepEqual(validateConfig(config), config)
})

void test('summarize counts and filter the query log', () => {
  const summary = summarize({ blocked: 1, local: 0, cached: 1, forwarded: 2, error: 0 })
  assert.equal(summary.total, 4)
  assert.equal(summary.rows.find((r: { key: string }) => r.key === 'forwarded')!.share, 0.5)
  assert.equal(summarize({}).rows[0].share, 0)
  const entries = [
    { name: 'Ads.com', decision: 'blocked', profileId: 'casa' },
    { name: 'ok.com', decision: 'cached', profileId: 'kids' },
  ]
  assert.equal(filterHistory(entries, { text: ' ADS ' }).length, 1)
  assert.equal(filterHistory(entries, { decision: 'cached', profileId: 'casa' }).length, 0)
  assert.equal(filterHistory(entries, {}).length, 2)
  assert.equal(typeName(65), 'HTTPS')
  assert.equal(typeName(999), 'TYPE999')
})

void test('send tokens only in the authorization header and explain API errors', async () => {
  const calls: Array<{ path: string; init: RequestInit }> = []
  let reply = () => json(sample())
  const token = 'segredo-'.repeat(5)
  const api = createApi(token, {
    fetch: async (path, init = {}) => {
      calls.push({ path: String(path), init })
      return reply()
    },
  })
  await api.getConfig()
  await api.putConfig(sample())
  for (const { path, init } of calls) {
    assert.equal(path, '/api/config')
    assert.equal(new Headers(init.headers).get('Authorization'), `Bearer ${token}`)
    assert.equal(init.cache, 'no-store')
    assert.equal(init.credentials, 'omit')
    assert.equal(init.redirect, 'error')
    assert.ok(!String(init.body).includes(token))
  }
  const failsWith = async (status: number, body: unknown, message: RegExp) => {
    reply = () => json(body, status)
    await assert.rejects(
      api.getConfig(),
      (error: any) =>
        error?.constructor === ApiError && error.status === status && message.test(error.message),
    )
  }
  await failsWith(401, { error: 'Unauthorized' }, /rejected the token/)
  await failsWith(400, { error: 'profiles contains duplicates' }, /Details: profiles/)
  await failsWith(429, {}, /Wait/)
  await failsWith(503, { error: 'ADMIN_TOKEN must be set' }, /ADMIN_TOKEN/)
  await failsWith(503, { error: 'Service unavailable' }, /HTTP 503/)
  reply = () => new Response('<!doctype html>')
  await assert.rejects(api.getStats(), /Unexpected/)
})

void test('locking aborts pending requests', async () => {
  const api = createApi('x'.repeat(32), {
    fetch: (_, { signal } = {}) =>
      new Promise<Response>((_resolve, reject) => {
        signal!.addEventListener('abort', () => reject(signal!.reason))
      }),
  })
  const request = api.getConfig()
  api.close()
  await assert.rejects(request, ApiError)
})

function fakeServer() {
  const server = { config: sample(), puts: 0, fail: false }
  const api = {
    getConfig: async () => structuredClone(server.config),
    putConfig: async (next: Config) => {
      if (server.fail) {
        throw new ApiError(503, 'falhou')
      }
      server.config = structuredClone(next)
      server.puts++
    },
  }
  return { server, api }
}

void test('queued changes preserve edits from another tab', async () => {
  const { server, api } = fakeServer()
  const store = createStore(api, sample())
  server.config.profiles[1].name = 'Outra aba'
  const first = store.update(
    (c: Config) => {
      c.profiles[0].ads = false
    },
    { optimistic: true },
  )
  const second = store.update(
    (c: Config) => {
      c.profiles[0].parental = true
    },
    { optimistic: true },
  )
  assert.equal(store.config.profiles[0]!.ads, false)
  assert.equal(store.config.profiles[0]!.parental, true)
  await Promise.all([first, second])
  assert.deepEqual(
    [server.config.profiles[0].ads, server.config.profiles[0].parental, server.config.profiles[1].name],
    [false, true, 'Outra aba'],
  )
  assert.deepEqual(store.config, server.config)
})

void test('failed saves revert the preview and release the queue', async () => {
  const { server, api } = fakeServer()
  const store = createStore(api, sample())
  server.fail = true
  await assert.rejects(
    store.update(
      (c: Config) => {
        c.profiles[0].ads = false
      },
      { optimistic: true },
    ),
  )
  assert.equal(store.config.profiles[0]!.ads, true)
  server.fail = false
  await assert.rejects(
    store.update(() => {
      throw new ChangeError('não')
    }),
  )
  assert.equal(server.puts, 0)
  await store.update((c: Config) => {
    c.historyHours = 1
  })
  assert.equal(server.config.historyHours, 1)
})

void test('static assets follow the strict CSP', async () => {
  const [html, css, app, lib, headers] = await Promise.all(
    ['index.html', 'styles.css', 'app.js', 'lib.js', '_headers'].map(read),
  )
  const policy = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)![1]
  assert.ok(headers.includes(`Content-Security-Policy: ${policy}; frame-ancestors 'none'`))
  assert.match(policy, /^default-src 'none'/)
  assert.doesNotMatch(policy, /unsafe|data:|https?:|\*/)
  assert.match(html, /<html lang="en">/)
  assert.doesNotMatch(html, /<style|\sstyle=|\son\w+=|<script(?![^>]*\ssrc=)/i)
  for (const [, url] of html.matchAll(/(?:src|href)="([^"]+)"/g)) {
    assert.match(url, /^[/#](?!\/)/)
  }
  assert.doesNotMatch(css, /@import|url\(/)
  for (const script of [app, lib]) {
    assert.doesNotMatch(
      script,
      /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/,
    )
    assert.doesNotMatch(script, /localStorage|sessionStorage|indexedDB|document\.cookie|\bcaches\b/)
    assert.doesNotMatch(
      script.replace("createElementNS('http://www.w3.org/2000/svg',", ''),
      /['"`]https?:\/\/\w/,
    )
  }
  assert.deepEqual((await readdir(new URL('../public/', import.meta.url))).sort(), [
    '_headers',
    'app.js',
    'favicon.svg',
    'index.html',
    'lib.js',
    'styles.css',
  ])
})

void test('the admin token input cannot submit a URL parameter', async () => {
  const html = await read('index.html')
  const input = html.match(/<input id="admin-token"[^>]*>/)![0]
  assert.doesNotMatch(input, /\sname=/)
  assert.match(input, /type="password"/)
  assert.match(input, /autocomplete="off"/)
})

void test('dashboard element IDs are unique and match the script', async () => {
  const [html, app] = await Promise.all([read('index.html'), read('app.js')])
  const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])
  assert.equal(new Set(ids).size, ids.length)
  const known = new Set([
    ...ids,
    ...[...app.matchAll(/\bid: '([^']+)'/g)].map((m) => m[1]),
    ...[
      ...app.matchAll(/(?:secretField|nameField|profileField|choice|dateField|submitButton)\(\s*'([^']+)'/g),
    ].map((m) => m[1]),
  ])
  for (const [, id] of app.matchAll(/\$\('([^']+)'\)/g)) {
    assert.ok(known.has(id), id)
  }
})

void test('query log actions accept only exact canonical domains', () => {
  for (const value of ['com/a.example', '*.example', String.raw`foo\.example`, 'x:80', 'a b', '.']) {
    assert.equal(historyDomain(value), null)
  }
  assert.equal(historyDomain('a.example'), 'a.example')
})

void test('backups exclude pauses and stale revisions and restore access only on confirmation', () => {
  const data = { ...sample(), revision: 5 }
  data.profiles[0].pauseUntil = Date.now() + 10_000
  const file = backup(data)
  assert.ok(!file.includes('pauseUntil') && !file.includes('revision'))
  const next = { ...sample(), revision: 10, devices: [] }
  assert.throws(() => restore(next, file, 9), ChangeError)
  assert.throws(() => restore(next, '{}', 10), ChangeError)
  restore(next, file, 10)
  assert.equal(next.revision, 10)
  assert.deepEqual(validateConfig(next), validateConfig(sample()))
})
