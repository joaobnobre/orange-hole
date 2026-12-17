import { PROVIDERS, pattern } from './options'
import type { Provider } from './options'
import { isSource } from './blocklists'
import type { Config, Profile } from './contracts'

export const LIMITS = {
  profiles: 32,
  devices: 256,
  clients: 256,
  domains: 5000,
  records: 500,
  historyHours: 168,
} as const

/** The message is safe to show to the administrator. */
export class ValidationError extends Error {}

function fail(path: string, problem: string): never {
  throw new ValidationError(`${path} ${problem}`)
}

type ConfigKey =
  | keyof Config
  | 'url'
  | 'title'
  | 'cursor'
  | 'text'
  | 'transport'
  | 'decision'
  | 'from'
  | 'to'
  | keyof Profile
  | keyof Profile['records'][number]
  | keyof Config['devices'][number]
  | keyof Config['clients'][number]
// Each untrusted field is checked separately below before use.
// oxlint-disable-next-line quality/no-unsafe-dictionary-type -- Only the schema validator receives raw JSON fields.
function isObject(value: unknown): value is { [Key in ConfigKey]?: unknown } {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function object(value: unknown, path: string) {
  if (!isObject(value)) {
    fail(path, 'must be an object')
  }
  return value
}

function list<T>(
  value: unknown,
  path: string,
  max: number,
  parse: (item: unknown, path: string) => T,
): Array<T> {
  if (!Array.isArray(value)) {
    fail(path, 'must be an array')
  }
  if (value.length > max) {
    fail(path, `must have at most ${max} items`)
  }
  return value.map((item, index) => parse(item, `${path}[${index}]`))
}

function unique<T>(items: Array<T>, path: string, key: (item: T) => string): Array<T> {
  if (new Set(items.map(key)).size !== items.length) {
    fail(path, 'contains duplicates')
  }
  return items
}

function text(value: unknown, path: string): string {
  if (typeof value !== 'string') {
    fail(path, 'must be a string')
  }
  return value
}

function bool(value: unknown, path: string): boolean {
  if (typeof value !== 'boolean') {
    fail(path, 'must be true or false')
  }
  return value
}

function identifier(value: unknown, path: string): string {
  const id = text(value, path)
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
    fail(path, 'must be 1-64 letters, digits, "-" or "_"')
  }
  return id
}

function label(value: unknown, path: string): string {
  const name = text(value, path).trim()
  if (name.length < 1 || name.length > 64 || /\p{Cc}/u.test(name)) {
    fail(path, 'must be 1-64 printable characters')
  }
  return name
}

export function domain(value: unknown, path: string): string {
  const name = text(value, path).trim().toLowerCase().replace(/\.$/, '')
  if (name.length > 253 || !name.split('.').every((part) => /^[a-z0-9_-]{1,63}$/.test(part))) {
    fail(path, 'must be a domain name (no wildcard or URL; use punycode for non-ASCII names)')
  }
  return name
}

function ipv4(value: string): string | null {
  return /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?!$)|$)){4}$/.test(value) ? value : null
}

function ipv6(value: string): string | null {
  if (!value.includes(':') || !/^[0-9a-f:.]{2,45}$/i.test(value)) {
    return null
  }
  try {
    return new URL(`http://[${value}]/`).hostname.slice(1, -1)
  } catch {
    return null
  }
}

/** Canonical form of a single address, or null. IPv4-mapped IPv6 becomes plain IPv4. */
export function canonicalIp(value: string): string | null {
  const v6 = ipv6(value)
  const mapped = v6?.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/)
  if (!mapped) {
    return v6 ?? ipv4(value)
  }
  const high = Number.parseInt(mapped[1], 16)
  const low = Number.parseInt(mapped[2], 16)
  return [high >> 8, high & 255, low >> 8, low & 255].join('.')
}

function provider(value: unknown, path: string): Provider {
  if (value === 'cloudflare' || value === 'google' || value === 'quad9' || value === 'adguard') {
    return value
  }
  return fail(path, 'must be one of ' + Object.keys(PROVIDERS).join(', '))
}

function expression(value: unknown, path: string) {
  const rule = text(value, path)
  try {
    pattern(rule)
  } catch {
    fail(path, 'must be a valid, compact RE2 expression (1–128 ASCII characters)')
  }
  return rule
}

function listUrl(value: unknown, path: string) {
  const url = text(value, path)
  if (
    url.length > 512 ||
    !/^https:\/\/(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|cdn\.jsdelivr\.net|gitlab\.com|big\.oisd\.nl|small\.oisd\.nl|hosts\.oisd\.nl|adaway\.org|someonewhocares\.org)(?:\/[a-zA-Z0-9_.@/+~-]*)?$/.test(
      url,
    ) ||
    url.split('/').includes('..')
  ) {
    fail(path, 'must be an HTTPS file on a supported host without credentials, query or fragment')
  }
  return new URL(url).href
}

function validateProfile(value: unknown, path: string): Profile {
  const raw = object(value, path)
  const sources =
    raw.sources === undefined
      ? []
      : unique(
          list(raw.sources, path + '.sources', 11, (item, at) => {
            if (!isSource(item)) {
              fail(at, 'unknown blocklist')
            }
            return item
          }),
          path + '.sources',
          (item) => item,
        )
  if (
    raw.pauseUntil !== undefined &&
    (typeof raw.pauseUntil !== 'number' ||
      !Number.isSafeInteger(raw.pauseUntil) ||
      raw.pauseUntil < 0 ||
      raw.pauseUntil > Date.now() + 3_660_000)
  ) {
    fail(path, 'pause must end within an hour')
  }
  if (raw.mode !== undefined && raw.mode !== 'nxdomain' && raw.mode !== 'nodata' && raw.mode !== 'zero') {
    fail(path, 'unknown blocking mode')
  }
  if (raw.fallback !== undefined && raw.fallback === (raw.upstream ?? 'cloudflare')) {
    fail(path, 'fallback must differ from the primary resolver')
  }
  const result: Profile = {
    ...(raw.pauseUntil ? { pauseUntil: raw.pauseUntil } : undefined),
    ...(raw.mode ? { mode: raw.mode } : undefined),
    ...(raw.upstream !== undefined ? { upstream: provider(raw.upstream, path) } : undefined),
    ...(raw.fallback !== undefined ? { fallback: provider(raw.fallback, path) } : undefined),
    id: identifier(raw.id, `${path}.id`),
    name: label(raw.name, `${path}.name`),
    ads: bool(raw.ads, `${path}.ads`),
    trackers: bool(raw.trackers, `${path}.trackers`),
    parental: bool(raw.parental, `${path}.parental`),
    ...(sources.length ? { sources } : undefined),
    allow: [...new Set(list(raw.allow, `${path}.allow`, LIMITS.domains, domain))],
    block: [...new Set(list(raw.block, `${path}.block`, LIMITS.domains, domain))],
    records: unique(
      list(raw.records, `${path}.records`, LIMITS.records, (item, at) => {
        const record = object(item, at)
        if (record.type === 'CNAME') {
          return { name: domain(record.name, at), type: record.type, value: domain(record.value, at) }
        }
        if (record.type !== 'A' && record.type !== 'AAAA') {
          fail(`${at}.type`, 'must be A, AAAA or CNAME')
        }
        const address = text(record.value, `${at}.value`).trim()
        const parsed = record.type === 'A' ? ipv4(address) : ipv6(address)
        if (!parsed) {
          fail(`${at}.value`, `must be an ${record.type === 'A' ? 'IPv4' : 'IPv6'} address`)
        }
        return { name: domain(record.name, `${at}.name`), type: record.type, value: parsed }
      }),
      `${path}.records`,
      (item) => item.type + ':' + item.name,
    ),
  }
  for (const key of ['allowExact', 'blockExact', 'allowRegex', 'blockRegex'] as const) {
    const regex = key.endsWith('Regex')
    if (raw[key] !== undefined) {
      result[key] = [
        ...new Set(
          list(raw[key], path + '.' + key, regex ? 16 : LIMITS.domains, regex ? expression : domain),
        ),
      ]
    }
  }
  const names = new Set(result.records.map((r) => r.name))
  const aliases = new Map(result.records.filter((r) => r.type === 'CNAME').map((r) => [r.name, r.value]))
  for (const record of result.records) {
    if (record.type !== 'CNAME' && aliases.has(record.name)) {
      fail(path, 'a CNAME cannot share a name with an address')
    }
    let name = record.name
    for (let depth = 0; aliases.has(name); depth++) {
      if (depth >= 8) {
        fail(path, 'CNAME loop or chain longer than 8 aliases')
      }
      name = aliases.get(name) ?? ''
    }
    if (!names.has(name)) {
      fail(path, 'CNAME targets must have a local record in this profile')
    }
  }
  return result
}

/** Returns a normalized copy holding only known fields, or throws ValidationError. */
export function validateConfig(value: unknown): Config {
  const raw = object(value, 'config')
  const profiles = unique(
    list(raw.profiles, 'profiles', LIMITS.profiles, validateProfile),
    'profiles',
    (item) => item.id,
  )
  const known = new Set(profiles.map((item) => item.id))

  const profileId = (id: unknown, path: string): string => {
    const found = identifier(id, path)
    if (!known.has(found)) {
      fail(path, 'must refer to an existing profile')
    }
    return found
  }

  const devices = unique(
    list(raw.devices, 'devices', LIMITS.devices, (item, path) => {
      const device = object(item, path)
      const tokenHash = text(device.tokenHash, `${path}.tokenHash`)
      if (!/^[0-9a-f]{64}$/.test(tokenHash)) {
        fail(`${path}.tokenHash`, 'must be a lowercase SHA-256 hex digest')
      }
      return {
        id: identifier(device.id, `${path}.id`),
        name: label(device.name, `${path}.name`),
        profileId: profileId(device.profileId, `${path}.profileId`),
        tokenHash,
      }
    }),
    'devices',
    (item) => item.id,
  )
  unique(devices, 'devices tokenHash', (item) => item.tokenHash)

  const clients = unique(
    list(raw.clients, 'clients', LIMITS.clients, (item, path) => {
      const client = object(item, path)
      const ip = canonicalIp(text(client.ip, `${path}.ip`).trim())
      if (!ip) {
        fail(`${path}.ip`, 'must be one exact IPv4 or IPv6 address, not a range')
      }
      return { ip, profileId: profileId(client.profileId, `${path}.profileId`) }
    }),
    'clients',
    (item) => item.ip,
  )

  const historyHours = raw.historyHours ?? 0
  if (
    typeof historyHours !== 'number' ||
    !Number.isInteger(historyHours) ||
    historyHours < 0 ||
    historyHours > LIMITS.historyHours
  ) {
    fail('historyHours', `must be a whole number from 0 (off) to ${LIMITS.historyHours}`)
  }
  const customLists = unique(
    list(raw.customLists === undefined ? [] : raw.customLists, 'customLists', 8, (item, path) => {
      const row = object(item, path)
      const id = identifier(row.id, path)
      if (!id.startsWith('custom-') || !isSource(id)) {
        fail(path, 'invalid list ID')
      }
      return { id, title: label(row.title, path), url: listUrl(row.url, path) }
    }),
    'customLists',
    (item) => item.id,
  )
  unique(customLists, 'URLs', (item) => item.url)
  for (const profile of profiles) {
    if (
      profile.sources?.some((id) => id.startsWith('custom-') && !customLists.some((row) => row.id === id))
    ) {
      fail(profile.id, 'unknown custom list')
    }
  }
  const deviceStats = raw.deviceStats === undefined ? false : bool(raw.deviceStats, 'deviceStats')
  return {
    profiles,
    devices,
    clients,
    historyHours,
    ...(deviceStats ? { deviceStats } : undefined),
    ...(customLists.length ? { customLists } : undefined),
  }
}

export function historyFilter(value: unknown) {
  const raw = object(value, 'filters')
  const stringField = (key: ConfigKey) => {
    const item: unknown = raw[key]
    if (item === undefined) {
      return ''
    }
    const result = text(item, key)
    if (result.length > 253) {
      fail(key, 'too long')
    }
    return result
  }
  const integer = (key: ConfigKey, max = Number.MAX_SAFE_INTEGER) => {
    const item: unknown = raw[key]
    if (item === undefined) {
      return undefined
    }
    if (typeof item !== 'number' || !Number.isSafeInteger(item) || item < 0 || item > max) {
      fail(key, 'invalid number')
    }
    return item
  }
  const cursor = stringField('cursor')
  if (cursor && !/^\d{1,15}\.\d{1,15}$/.test(cursor)) {
    fail('cursor', 'is invalid')
  }
  return {
    cursor: cursor || undefined,
    text: stringField('text'),
    profileId: stringField('profileId'),
    transport: stringField('transport'),
    decision: stringField('decision'),
    type: integer('type', 65_535),
    from: integer('from'),
    to: integer('to'),
  }
}

export function lookupFields(value: unknown) {
  const raw = object(value, 'lookup')
  if (raw.type !== 1 && raw.type !== 28 && raw.type !== 5) {
    fail('type', 'must be 1, 28 or 5')
  }
  return { name: domain(raw.name, 'name'), profileId: identifier(raw.profileId, 'profileId'), type: raw.type }
}
