import { lineage } from './policy'
import type { Profile } from './contracts'

const HOUR = 3_600_000
const SOURCES = [
  {
    id: 'stevenblack',
    title: 'StevenBlack Unified',
    hours: 24,
    path: 'StevenBlack/hosts/master/hosts',
    minimum: 40_000,
  },
  {
    id: 'kadhosts',
    title: 'KADhosts',
    hours: 48,
    path: 'FiltersHeroes/KADhosts/master/KADhosts.txt',
    minimum: 15_000,
  },
  {
    id: 'hagezi',
    title: 'HaGeZi Multi NORMAL',
    hours: 8,
    path: 'hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt',
    minimum: 80_000,
  },
] as const
export type SourceId = (typeof SOURCES)[number]['id'] | `custom-${string}`
interface Source {
  id: SourceId
  title: string
  hours: number
  minimum: number
  url: string
}
export interface ListMatch {
  source: SourceId
  rule: string
  name: string
}

export function isSource(value: unknown): value is SourceId {
  return (
    SOURCES.some(({ id }) => id === value) ||
    (typeof value === 'string' && /^custom-[a-f0-9]{32}$/.test(value))
  )
}

interface State {
  url: string | null
  title: string | null
  source: SourceId
  checked: number
  updated: number
  domains: number
  expires: number
  failed: number
  etag: string | null
}

function describe(row: State): Source {
  const builtIn = SOURCES.find((item) => item.id === row.source)
  if (builtIn) {
    return { ...builtIn, url: 'https://raw.githubusercontent.com/' + builtIn.path }
  }
  if (!row.url || !row.title) {
    throw new Error('Missing list')
  }
  return { id: row.source, title: row.title, url: row.url, hours: 24, minimum: 1 }
}

export async function listSources(db: D1Database) {
  const { results } = await db
    .prepare(
      'SELECT source, url, title, checked, updated, domains, expires, failed FROM blocklists ORDER BY source',
    )
    .all<State>()
  return results.map((state) => {
    const { id, title, hours } = describe(state)
    return {
      id,
      title,
      hours,
      checked: state.checked,
      updated: state.updated,
      domains: state.domains,
      failed: Boolean(state.failed),
      busy: state.expires > Date.now(),
    }
  })
}

const BUCKETS = 2048
function bucket(name: string) {
  let hash = 0
  for (let i = 0; i < name.length; i++) {
    hash = Math.imul(hash, 31) + name.charCodeAt(i)
  }
  return hash & (BUCKETS - 1)
}

export async function matchesSource(db: D1Database, ids: NonNullable<Profile['sources']>, name: string) {
  return Boolean(await findSource(db, ids, [name]))
}

export async function findSource(db: D1Database, ids: NonNullable<Profile['sources']>, names: Array<string>) {
  const candidates = names.flatMap((name) =>
    lineage(name)
      .filter((domain) => domain.includes('.') && !domain.includes('\\'))
      .map((rule) => ({ name, rule })),
  )
  if (!ids.length || !candidates.length) {
    return null
  }
  // Scan the small suffix array first. Every inner lookup uses the composite primary key.
  const keys = candidates.map(({ name, rule }) => [bucket(rule), '\n' + rule + '\n', name, rule])
  const hit = await db
    .prepare(
      `SELECT b.source, json_extract(q.value,'$[2]') AS name, json_extract(q.value,'$[3]') AS rule FROM json_each(?) AS q
    CROSS JOIN blocklist_buckets b
    WHERE b.source IN (${ids.map(() => '?').join(',')})
      AND b.bucket=json_extract(q.value,'$[0]') AND instr(b.names,json_extract(q.value,'$[1]')) > 0 LIMIT 1`,
    )
    .bind(JSON.stringify(keys), ...ids)
    .first<ListMatch>()
  return hit
}

const MAX_BYTES = 8 * 1024 * 1024
async function readList(response: Response) {
  if (
    response.status !== 200 ||
    !response.body ||
    Number(response.headers.get('content-length')) > MAX_BYTES ||
    !response.headers.get('content-type')?.toLowerCase().startsWith('text/plain')
  ) {
    throw new Error('Invalid blocklist response')
  }
  const reader = response.body.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: true })
  let bytes = 0
  let text = ''
  while (true) {
    const chunk = await reader.read()
    if (chunk.done) {
      break
    }
    const data: unknown = chunk.value
    if (!ArrayBuffer.isView(data) || (bytes += data.byteLength) > MAX_BYTES) {
      await reader.cancel()
      throw new Error('Oversized blocklist')
    }
    text += decoder.decode(data, { stream: true })
  }
  return text + decoder.decode()
}

export function parseList(id: SourceId, text: string) {
  const custom = id.startsWith('custom-')
  const names = new Set<string>()
  let invalid = 0
  let start = 0
  while (start < text.length) {
    const end = text.indexOf('\n', start)
    const raw = text.slice(start, end === -1 ? text.length : end).trim()
    start = end === -1 ? text.length : end + 1
    if (custom && (raw.startsWith('!') || raw.startsWith('[Adblock'))) {
      continue
    }
    // Never turn exceptions, cosmetic rules or URL-specific filters into DNS blocks.
    if (custom && (raw.startsWith('@@') || raw.includes('##') || raw.includes('#@#'))) {
      throw new Error('Unsupported filter syntax')
    }
    const line = raw.split('#', 1)[0].trim()
    if (!line) {
      continue
    }
    const name = (
      custom && line.startsWith('||') && line.endsWith('^')
        ? line.slice(2, -1)
        : id === 'hagezi' || (custom && !/\s/.test(line))
          ? line
          : /^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+(\S+)$/.exec(line)?.[1]
    )?.toLowerCase()
    if (
      !name ||
      name.length > 253 ||
      !/^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$/.test(name) ||
      name === 'localhost.localdomain' ||
      name.endsWith('.localhost')
    ) {
      invalid++
      continue
    }
    names.add(name)
    if (names.size > 300_000) {
      throw new Error('Too many blocklist entries')
    }
  }
  if (invalid > Math.max(50, names.size * 0.01)) {
    throw new Error('Unexpected blocklist format')
  }
  return names
}

async function replaceList(db: D1Database, source: Source, state: State, lease: string, response: Response) {
  const text = await readList(response)
  const names = parseList(source.id, text)
  const expected = Number(
    /^# Number of (?:unique domains|entries): ([\d,]+)/m.exec(text)?.[1]?.replaceAll(',', ''),
  )
  if (
    names.size < Math.max(source.minimum, state.domains * 0.7) ||
    (expected && names.size < expected * 0.98)
  ) {
    throw new Error('Incomplete blocklist')
  }
  const buckets = Array.from({ length: BUCKETS }, () => '\n')
  for (const name of names) {
    buckets[bucket(name)] += name + '\n'
  }
  const { id } = source
  const guard = 'EXISTS (SELECT 1 FROM blocklists WHERE source=? AND lease=?)'
  const statements = [
    db.prepare('DELETE FROM blocklist_buckets WHERE source=? AND ' + guard).bind(id, id, lease),
  ]
  // D1 executes the batch atomically. Bound each parameter well below the 2 MB row limit.
  for (let offset = 0; offset < BUCKETS; offset += 128) {
    statements.push(
      db
        .prepare(
          `INSERT INTO blocklist_buckets(source,bucket,names)
      SELECT ?, key+?, value FROM json_each(?) WHERE ${guard}`,
        )
        .bind(id, offset, JSON.stringify(buckets.slice(offset, offset + 128)), id, lease),
    )
  }
  const now = Date.now()
  statements.push(
    db
      .prepare(
        `UPDATE blocklists SET domains=?, updated=?, checked=?, etag=?, failed=0,lease=NULL,expires=0
    WHERE source=? AND lease=?`,
      )
      .bind(names.size, now, now, response.headers.get('etag'), id, lease),
  )
  await db.batch(statements)
}

export async function refreshSource(db: D1Database, id: SourceId, download: typeof fetch = fetch) {
  const lease = crypto.randomUUID()
  const now = Date.now()
  const state = await db
    .prepare(
      `UPDATE blocklists SET lease=?, expires=?
    WHERE source=? AND expires<=? RETURNING *`,
    )
    .bind(lease, now + 120_000, id, now)
    .first<State>()
  if (!state) {
    return
  }
  try {
    const source = describe(state)
    const response = await download(source.url, {
      headers: state.etag && state.domains ? { 'If-None-Match': state.etag } : {},
      redirect: 'manual',
      signal: AbortSignal.timeout(25_000),
    })
    if (response.status === 304 && state.etag && state.domains) {
      await db
        .prepare('UPDATE blocklists SET checked=?,failed=0,lease=NULL,expires=0 WHERE source=? AND lease=?')
        .bind(Date.now(), id, lease)
        .run()
    } else {
      await replaceList(db, source, state, lease, response)
    }
  } catch {
    await db
      .prepare('UPDATE blocklists SET checked=?,failed=1,lease=NULL,expires=0 WHERE source=? AND lease=?')
      .bind(Date.now(), id, lease)
      .run()
  }
}

export async function refreshDue(db: D1Database) {
  const { results } = await db
    .prepare("SELECT DISTINCT s.value AS id FROM profiles AS p, json_each(p.data,'$.sources') AS s")
    .all<{ id: string }>()
  if (!results.length) {
    return
  }
  const due = (await listSources(db))
    .filter(
      (item) =>
        !item.busy &&
        results.some((row) => row.id === item.id) &&
        Date.now() - item.checked >= (item.failed ? 1 : item.hours) * HOUR,
    )
    .sort((a, b) => a.checked - b.checked)
  // Limit scheduled work to one download per existing 15-minute cleanup tick.
  if (due[0]) {
    await refreshSource(db, due[0].id)
  }
}
