import { validateConfig } from './validation'
import type { Config, Profile, Result, Transport } from './contracts'

/** Hard cap on stored history rows, whatever the retention time. */
export const HISTORY_ROWS = 50_000
const HISTORY_PAGE = 500
const HOUR = 3_600_000

export interface Access {
  profile: Profile
  historyEpoch: number
  device?: { id: string; revision: number }
  historyHours: number
}
export interface HistoryEntry {
  time: number
  name: string
  type: number
  decision: string
  transport: string
  profileId: string
}
export type Stats = Record<Result['decision'], number>

export async function getConfig(db: D1Database): Promise<Config & { revision: number }> {
  // A batch is one transaction, so the reads agree with each other.
  const [profiles, devices, clients, settings, lists] = await db.batch<{
    data?: string
    deviceStats?: number
    revision?: number
    historyHours?: number
  }>([
    db.prepare('SELECT data FROM profiles ORDER BY position'),
    db.prepare(
      'SELECT id, name, profile_id AS profileId, token_hash AS tokenHash FROM devices ORDER BY position',
    ),
    db.prepare('SELECT ip, profile_id AS profileId FROM clients ORDER BY position'),
    db.prepare(
      'SELECT revision, device_stats AS deviceStats, history_hours AS historyHours FROM settings WHERE id = 1',
    ),
    db.prepare('SELECT source AS id,title,url FROM blocklists WHERE url IS NOT NULL ORDER BY rowid'),
  ])
  const { revision, historyHours } = settings.results[0]
  if (revision === undefined) {
    throw new Error('Missing configuration revision')
  }
  const config = validateConfig({
    profiles: profiles.results.map((row) => JSON.parse(row.data ?? 'null') as unknown),
    devices: devices.results,
    clients: clients.results,
    historyHours,
    deviceStats: Boolean(settings.results[0].deviceStats),
    customLists: lists.results,
  })
  return { ...config, revision }
}

/** Replaces the whole configuration atomically. `config` must already be validated. */
export async function putConfig(db: D1Database, config: Config, revision: number): Promise<boolean> {
  // json_each keeps this to a fixed number of statements however large the config is.
  // D1 batches are atomic. A stale revision makes every statement a no-op.
  const guard = 'WHERE (SELECT revision FROM settings WHERE id = 1) = ?'
  const lists = JSON.stringify(config.customLists ?? [])
  const results = await db.batch([
    db
      .prepare(
        `DELETE FROM blocklists ${guard} AND url IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM json_each(?) WHERE json_extract(value,'$.id')=source AND json_extract(value,'$.url')=blocklists.url)`,
      )
      .bind(revision, lists),
    db
      .prepare(
        `INSERT INTO blocklists(source,title,url)
      SELECT json_extract(value,'$.id'),json_extract(value,'$.title'),json_extract(value,'$.url') FROM json_each(?) ${guard}
      ON CONFLICT(source) DO UPDATE SET title=excluded.title`,
      )
      .bind(lists, revision),
    db
      .prepare(
        `DELETE FROM device_totals ${guard} AND (?=0 OR NOT EXISTS (
      SELECT 1 FROM devices d JOIN json_each(?) j ON d.id=json_extract(j.value,'$.id')
      WHERE d.id=device_totals.device AND d.token_hash=json_extract(j.value,'$.tokenHash')))`,
      )
      .bind(revision, Number(Boolean(config.deviceStats)), JSON.stringify(config.devices)),
    db.prepare(`DELETE FROM devices ${guard}`).bind(revision),
    db.prepare(`DELETE FROM clients ${guard}`).bind(revision),
    db.prepare(`DELETE FROM profiles ${guard}`).bind(revision),
    db
      .prepare(
        `INSERT INTO profiles (id, position, data)
      SELECT json_extract(value, '$.id'), key, value FROM json_each(?) ${guard}`,
      )
      .bind(JSON.stringify(config.profiles), revision),
    db
      .prepare(
        `INSERT INTO devices (id, position, name, profile_id, token_hash)
      SELECT json_extract(value, '$.id'), key, json_extract(value, '$.name'),
        json_extract(value, '$.profileId'), json_extract(value, '$.tokenHash')
      FROM json_each(?) ${guard}`,
      )
      .bind(JSON.stringify(config.devices), revision),
    db
      .prepare(
        `INSERT INTO clients (ip, position, profile_id)
      SELECT json_extract(value, '$.ip'), key, json_extract(value, '$.profileId')
      FROM json_each(?) ${guard}`,
      )
      .bind(JSON.stringify(config.clients), revision),
    // Apply the shorter of the previous and next retention periods before switching.
    db
      .prepare(
        `DELETE FROM history ${guard} AND (
      ? = 0 OR (SELECT history_hours FROM settings WHERE id = 1) = 0 OR
      time <= ? - MIN(?, (SELECT history_hours FROM settings WHERE id = 1)) * ${HOUR})`,
      )
      .bind(revision, config.historyHours, Date.now(), config.historyHours),
    db
      .prepare(
        `UPDATE settings SET device_stats=?3, history_hours = ?1, revision = revision + 1,
      history_epoch = history_epoch + CASE WHEN ?1 = 0 AND history_hours > 0 THEN 1 ELSE 0 END
      WHERE id = 1 AND revision = ?2 RETURNING revision`,
      )
      .bind(config.historyHours, revision, Number(Boolean(config.deviceStats))),
  ])
  return results.at(-1)?.results.length === 1
}

/** Every credential that can currently resolve, for rejecting strangers without a lookup each. */
export async function getIdentities(db: D1Database): Promise<{ tokens: Set<string>; ips: Set<string> }> {
  const [devices, clients] = await db.batch<{ id: string }>([
    db.prepare('SELECT token_hash AS id FROM devices'),
    db.prepare('SELECT ip AS id FROM clients'),
  ])
  return {
    tokens: new Set(devices.results.map((row) => row.id)),
    ips: new Set(clients.results.map((row) => row.id)),
  }
}

async function access(statement: D1PreparedStatement): Promise<Access | null> {
  const row = await statement.first<{
    data: string
    historyHours: number
    historyEpoch: number
    device?: string
    revision: number
  }>()
  if (!row) {
    return null
  }
  // Only putConfig writes this column after validating the entire profile.
  // oxlint-disable-next-line typescript/no-unsafe-assignment -- Avoid revalidating up to 10,000 rules per DNS query.
  const profile: Profile = JSON.parse(row.data)
  return {
    profile,
    historyHours: row.historyHours,
    historyEpoch: row.historyEpoch,
    ...(row.device ? { device: { id: row.device, revision: row.revision } } : undefined),
  }
}

export function accessByToken(db: D1Database, tokenHash: string): Promise<Access | null> {
  return access(
    db
      .prepare(
        `SELECT p.data, s.history_hours AS historyHours, s.history_epoch AS historyEpoch, CASE WHEN s.device_stats THEN d.id END AS device, s.revision
    FROM devices d JOIN profiles p ON p.id = d.profile_id JOIN settings s ON s.id = 1
    WHERE d.token_hash = ?`,
      )
      .bind(tokenHash),
  )
}

export function accessByIp(db: D1Database, ip: string): Promise<Access | null> {
  return access(
    db
      .prepare(
        `SELECT p.data, s.history_hours AS historyHours, s.history_epoch AS historyEpoch
    FROM clients c JOIN profiles p ON p.id = c.profile_id JOIN settings s ON s.id = 1
    WHERE c.ip = ?`,
      )
      .bind(ip),
  )
}

export async function record(
  db: D1Database,
  { profile, historyHours, historyEpoch, device }: Access,
  result: Result,
  transport: Transport,
): Promise<void> {
  const statements = [
    db.prepare('UPDATE stats SET count = count + 1 WHERE decision = ?').bind(result.decision),
  ]
  if (device && transport === 'doh') {
    statements.push(
      db
        .prepare(
          `INSERT INTO device_totals(device,total,blocked,errors)
    SELECT ?,1,?,? FROM settings WHERE id=1 AND device_stats=1 AND revision=?
    ON CONFLICT(device) DO UPDATE SET total=total+1,blocked=blocked+excluded.blocked,errors=errors+excluded.errors`,
        )
        .bind(
          device.id,
          Number(result.decision === 'blocked'),
          Number(result.decision === 'error'),
          device.revision,
        ),
    )
  }
  if (historyHours > 0) {
    statements.push(
      // A delayed write must never repopulate a cleared or disabled log.
      db
        .prepare(
          `INSERT INTO history (time, name, type, decision, transport, profile_id)
        SELECT ?, ?, ?, ?, ?, ? FROM settings WHERE id = 1 AND history_hours > 0 AND history_epoch = ?`,
        )
        .bind(Date.now(), result.name, result.type, result.decision, transport, profile.id, historyEpoch),
      db.prepare('DELETE FROM history WHERE id <= (SELECT MAX(id) FROM history) - ?').bind(HISTORY_ROWS),
    )
  }
  await db.batch(statements)
}

export async function deviceTotals(db: D1Database) {
  return (await db.prepare('SELECT device,total,blocked,errors FROM device_totals').all()).results
}

export async function getStats(db: D1Database): Promise<Stats> {
  const { results } = await db
    .prepare('SELECT decision, count FROM stats')
    .all<{ decision: Result['decision']; count: number }>()
  const stats: Stats = { blocked: 0, local: 0, cached: 0, forwarded: 0, error: 0 }
  for (const row of results) {
    stats[row.decision] = row.count
  }
  return stats
}

export interface HistoryFilter {
  text?: string
  profileId?: string
  transport?: string
  decision?: string
  type?: number
  from?: number
  to?: number
  cursor?: string
}
export async function historyPage(db: D1Database, filter: HistoryFilter = {}, limit = HISTORY_PAGE) {
  const [at, id] = filter.cursor?.split('.').map(Number) ?? [Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]
  const { results } = await db
    .prepare(
      `SELECT id,time,name,type,decision,transport,profile_id AS profileId
    FROM history WHERE (SELECT history_hours FROM settings WHERE id=1)>0
    AND time > ?1 - (SELECT history_hours FROM settings WHERE id=1)*${HOUR}
    AND (time,id)<(?2,?3) AND time>=?4 AND time<=?5
    AND (?6='' OR transport=?6) AND (?7='' OR decision=?7) AND (?8='' OR profile_id=?8)
    AND (?9=0 OR type=?9) AND instr(name,?10)>0
    ORDER BY time DESC,id DESC LIMIT ?11`,
    )
    .bind(
      Date.now(),
      at,
      id,
      filter.from ?? 0,
      filter.to ?? Number.MAX_SAFE_INTEGER,
      filter.transport ?? '',
      filter.decision ?? '',
      filter.profileId ?? '',
      filter.type ?? 0,
      filter.text?.trim().toLowerCase() ?? '',
      limit + 1,
    )
    .all<HistoryEntry & { id: number }>()
  const last = results[limit - 1]
  return {
    entries: results.slice(0, limit).map(({ id: _, ...entry }) => entry),
    cursor: results.length > limit ? last.time + '.' + last.id : null,
  }
}

export async function clearHistory(db: D1Database): Promise<void> {
  await db.batch([
    db.prepare('UPDATE settings SET history_epoch = history_epoch + 1 WHERE id = 1'),
    db.prepare('DELETE FROM history'),
  ])
}

/** Deletes everything past the retention time; with history off, that is everything. */
export function expireHistory(db: D1Database): D1PreparedStatement {
  return db
    .prepare(
      `DELETE FROM history
    WHERE (SELECT history_hours FROM settings WHERE id = 1) = 0 OR time <= ? - (SELECT history_hours FROM settings WHERE id = 1) * ${HOUR}`,
    )
    .bind(Date.now())
}
