// Dashboard logic shared with tests. No DOM dependencies.

export const ADMIN_TOKEN_MIN = 32

// Keep in sync with src/validation.ts.
export const LIMITS = {
  profiles: 32,
  devices: 256,
  clients: 256,
  domains: 5000,
  records: 500,
  historyHours: 168,
}

export const DECISIONS = {
  blocked: 'Blocked',
  local: 'Local',
  cached: 'Cached',
  forwarded: 'Forwarded',
  error: 'Error',
}

export const TRANSPORTS = { udp: 'UDP', tcp: 'TCP', doh: 'DoH' }

const DNS_TYPES = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  35: 'NAPTR',
  43: 'DS',
  46: 'RRSIG',
  48: 'DNSKEY',
  52: 'TLSA',
  64: 'SVCB',
  65: 'HTTPS',
  255: 'ANY',
  257: 'CAA',
}

export const typeName = (type) => DNS_TYPES[type] ?? `TYPE${type}`

// Bearer tokens must contain only visible ASCII.
export const isAdminToken = (token) => token.length >= ADMIN_TOKEN_MIN && /^[\u0021-\u007e]+$/.test(token)

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')

/** Encode 32 random bytes as 64 hex characters. */
export const randomToken = () => toHex(crypto.getRandomValues(new Uint8Array(32)))

/** Hash the token text as received in the Bearer header. */
export async function sha256Hex(text) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))))
}

export const newId = () => toHex(crypto.getRandomValues(new Uint8Array(16)))

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?!$)|$)){4}$/

export const normalizeIpv4 = (text) => (IPV4.test(text.trim()) ? text.trim() : null)

export function normalizeIpv6(text) {
  const value = text.trim()
  if (!value.includes(':') || !/^[\da-f:.]+$/i.test(value)) {
    return null
  }
  try {
    return new URL(`http://[${value}]/`).hostname.slice(1, -1)
  } catch {
    return null
  }
}

/** Canonicalize mapped IPv6 addresses as IPv4. */
export function normalizeIp(text) {
  const v6 = normalizeIpv6(text)
  const mapped = v6?.match(/^::ffff:([\da-f]{1,4}):([\da-f]{1,4})$/)
  if (mapped) {
    const [high, low] = [Number.parseInt(mapped[1], 16), Number.parseInt(mapped[2], 16)]
    return [high >> 8, high & 255, low >> 8, low & 255].join('.')
  }
  return v6 ?? normalizeIpv4(text)
}

/** Accept pasted URLs and wildcard domains. Return lowercase ASCII or null. */
export function normalizeDomain(text) {
  let host = text
    .trim()
    .replace(/^[a-z][a-z\d+.-]*:\/\//i, '')
    .replace(/[/?#].*$/, '')
  host = host.replace(/:\d+$/, '').replace(/^\*\./, '').replace(/\.$/, '')
  if (!host || /[\s@:%\\[\]]/.test(host) || normalizeIpv4(host)) {
    return null
  }
  if (/\P{ASCII}/u.test(host)) {
    try {
      host = new URL(`http://${host}/`).hostname
    } catch {
      return null
    }
  }
  host = host.toLowerCase()
  const valid =
    host.length <= 253 &&
    host.split('.').every((label) => /^[a-z\d_](?:[a-z\d_-]{0,61}[a-z\d_])?$/.test(label))
  return valid ? host : null
}

/** Read lines, comma-separated domains or hosts file entries. */
export function parseDomains(text) {
  const valid = new Set()
  const invalid = []
  for (const line of text.split(/\r?\n/)) {
    const parts = line
      .replace(/(^|\s)[#!].*$/, '')
      .split(/[\s,;]+/)
      .filter(Boolean)
    if (parts.length > 1 && normalizeIp(parts[0])) {
      parts.shift()
    }
    for (const part of parts) {
      const domain = normalizeDomain(part)
      if (domain) {
        valid.add(domain)
      } else {
        invalid.push(part)
      }
    }
  }
  return { valid: [...valid], invalid }
}

export const newProfile = (name) => ({
  id: newId(),
  name,
  ads: true,
  trackers: true,
  parental: false,
  allow: [],
  block: [],
  records: [],
})

/** Safe to display directly to the administrator. */
export class ChangeError extends Error {}

const roomFor = (list, max, what) => {
  if (list.length > max) {
    throw new ChangeError(`Limit reached. You can add up to ${max} ${what}.`)
  }
}

const findOr = (list, test, message) => {
  const found = list.find(test)
  if (!found) {
    throw new ChangeError(message)
  }
  return found
}

export const getProfile = (config, id) =>
  findOr(config.profiles, (p) => p.id === id, 'This profile no longer exists. Reload the page.')

export const getDevice = (config, id) =>
  findOr(config.devices, (d) => d.id === id, 'This device no longer exists. Reload the page.')

export const getClient = (config, ip) =>
  findOr(config.clients, (c) => c.ip === ip, 'This IP is no longer allowed. Reload the page.')

export function addProfile(config, profile) {
  config.profiles.push(profile)
  roomFor(config.profiles, LIMITS.profiles, 'profiles')
}

export function addDevice(config, device) {
  getProfile(config, device.profileId)
  config.devices.push(device)
  roomFor(config.devices, LIMITS.devices, 'devices')
}

/** Move exact matches out of the opposite list. */
export function addRules(config, profileId, list, domains) {
  const profile = getProfile(config, profileId)
  const other = list === 'allow' ? 'block' : 'allow'
  profile[list] = [...new Set([...profile[list], ...domains])].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  roomFor(profile[list], LIMITS.domains, 'domains per list')
  const moved = new Set(domains)
  profile[other] = profile[other].filter((domain) => !moved.has(domain))
}

export function addRecord(config, profileId, { name, type, value }) {
  const domain = normalizeDomain(name)
  if (!domain) {
    throw new ChangeError('Enter a valid name, such as nas.home.arpa.')
  }
  if (type === 'CNAME') {
    const target = historyDomain(value.trim().toLowerCase().replace(/\.$/, ''))
    if (!target || !getProfile(config, profileId).records.some((item) => item.name === target)) {
      throw new ChangeError('Add the target as a local record first.')
    }
    value = target
  }
  const address = type === 'CNAME' ? value : type === 'A' ? normalizeIpv4(value) : normalizeIpv6(value)
  if (!address) {
    throw new ChangeError(
      type === 'A'
        ? 'An A record needs an IPv4 address such as 192.168.1.10.'
        : 'An AAAA record needs an IPv6 address such as fd00::10.',
    )
  }
  const { records } = getProfile(config, profileId)
  // The resolver serves one address per name and type.
  if (records.some((r) => r.name === domain && (r.type === type || type === 'CNAME' || r.type === 'CNAME'))) {
    throw new ChangeError(`${domain} already has a ${type} record. Remove it first.`)
  }
  records.push({ name: domain, type, value: address })
  roomFor(records, LIMITS.records, 'records per profile')
}

export function addClient(config, ip, profileId) {
  const address = normalizeIp(ip)
  if (!address) {
    throw new ChangeError('Enter a valid IPv4 or IPv6 address without a network mask.')
  }
  getProfile(config, profileId)
  if (config.clients.some((c) => c.ip === address)) {
    throw new ChangeError('This IP is already allowed.')
  }
  config.clients.push({ ip: address, profileId })
  roomFor(config.clients, LIMITS.clients, 'IPs')
}

export const profileUse = (config, id) => ({
  devices: config.devices.filter((d) => d.profileId === id).length,
  clients: config.clients.filter((c) => c.profileId === id).length,
})

export function removeProfile(config, id) {
  const use = profileUse(config, id)
  if (use.devices || use.clients) {
    throw new ChangeError('Reassign the devices and IPs using this profile before deleting it.')
  }
  config.profiles = config.profiles.filter((p) => p.id !== id)
}

export function summarize(stats) {
  const rows = Object.keys(DECISIONS).map((key) => ({
    key,
    label: DECISIONS[key],
    count: Number(stats[key]) || 0,
  }))
  const total = rows.reduce((sum, row) => sum + row.count, 0)
  return { total, rows: rows.map((row) => ({ ...row, share: total ? row.count / total : 0 })) }
}

export function historyDomain(name) {
  return name.length <= 253 && name.split('.').every((label) => /^[a-z0-9_-]{1,63}$/.test(label))
    ? name
    : null
}

export function filterHistory(entries, { text = '', decision = '', profileId = '' }) {
  const needle = text.trim().toLowerCase()
  return entries.filter(
    (e) =>
      e.name.toLowerCase().includes(needle) &&
      (!decision || e.decision === decision) &&
      (!profileId || e.profileId === profileId),
  )
}

export class ApiError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

const statusMessage = (status) => {
  if (status === 401 || status === 403) {
    return 'The server rejected the token.'
  }
  if (status === 409) {
    return 'Another session saved changes. Reload the dashboard and try again.'
  }
  if (status === 413) {
    return 'Configuration exceeds 1 MB. Remove some rules and try again.'
  }
  if (status === 429) {
    return 'Too many attempts. Wait a moment and try again.'
  }
  if (status >= 500) {
    return `Server error (HTTP ${status}). Try again shortly.`
  }
  return `Request denied (HTTP ${status}).`
}

/** Keep the token in this closure until close(). */
export function createApi(token, { fetch = globalThis.fetch.bind(globalThis), timeout = 15_000 } = {}) {
  const session = new AbortController()
  async function call(method, path, body, deadline = timeout) {
    let response
    try {
      response = await fetch(path, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          ...(body === undefined ? undefined : { 'Content-Type': 'application/json' }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        cache: 'no-store',
        credentials: 'omit',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
        signal: AbortSignal.any([session.signal, AbortSignal.timeout(deadline)]),
      })
    } catch {
      throw new ApiError(0, 'No response. Check your connection and try again.')
    }
    const text = await response.text().catch(() => '')
    let data = null
    try {
      data = JSON.parse(text)
    } catch {
      // Check for required response data below.
    }
    if (!response.ok) {
      if (response.status === 503 && String(data?.error).includes('ADMIN_TOKEN')) {
        throw new ApiError(
          503,
          `Set ADMIN_TOKEN to at least ${ADMIN_TOKEN_MIN} characters. Check your local .dev.vars or the Worker secret.`,
        )
      }
      const detail =
        typeof data?.error === 'string' &&
        response.status < 500 &&
        ![401, 403, 413, 429].includes(response.status)
          ? ` Details: ${data.error.slice(0, 200)}`
          : ''
      throw new ApiError(response.status, statusMessage(response.status) + detail)
    }
    if (method === 'GET' && (data === null || typeof data !== 'object')) {
      throw new ApiError(
        response.status,
        'Unexpected response. Check that the API is deployed at this address.',
      )
    }
    return data
  }
  return {
    getConfig: () => call('GET', '/api/config'),
    putConfig: (config) => call('PUT', '/api/config', config),
    getLists: () => call('GET', '/api/blocklists'),
    refreshList: (id) => call('POST', '/api/blocklists?source=' + encodeURIComponent(id), undefined, 60_000),
    lookup: (body) => call('POST', '/api/lookup', body),
    search: (body) => call('POST', '/api/history', body),
    deviceTotals: () => call('GET', '/api/devices/stats'),
    getStats: () => call('GET', '/api/stats'),
    getHistory: async () => (await call('GET', '/api/history')).entries ?? [],
    clearHistory: () => call('DELETE', '/api/history'),
    close() {
      token = ''
      session.abort()
    },
  }
}

/**
 * Queue edits and reapply each to the latest revision from the server.
 */
export function createStore(api, initial, onChange = () => {}) {
  let base = initial
  let pending = []
  let queue = Promise.resolve()
  return {
    get config() {
      const draft = structuredClone(base)
      for (const change of pending) {
        try {
          change(draft)
        } catch {
          // Report errors when the queued change runs.
        }
      }
      return draft
    },
    update(change, { optimistic = false } = {}) {
      if (optimistic) {
        pending.push(change)
      }
      const run = queue.then(async () => {
        try {
          const next = await api.getConfig()
          change(next)
          base = (await api.putConfig(next)) ?? next
        } finally {
          pending = pending.filter((item) => item !== change)
          onChange()
        }
      })
      queue = run.catch(() => {})
      return run
    },
  }
}

export function backup(config) {
  const { revision: _, ...settings } = structuredClone(config)
  for (const profile of settings.profiles) {
    delete profile.pauseUntil
  }
  return JSON.stringify({ format: 'orange-hole-v1', settings })
}

export function restore(config, content, revision) {
  if (config.revision !== revision) {
    throw new ChangeError('Configuration changed. Reload before importing.')
  }
  let data
  try {
    data = JSON.parse(content)
  } catch {
    throw new ChangeError('Invalid JSON file.')
  }
  if (
    data?.format !== 'orange-hole-v1' ||
    !Array.isArray(data.settings?.profiles) ||
    !Array.isArray(data.settings.devices) ||
    !Array.isArray(data.settings.clients) ||
    !Number.isInteger(data.settings.historyHours)
  ) {
    throw new ChangeError('Choose an Orange Hole settings backup.')
  }
  const { profiles, devices, clients, historyHours, deviceStats, customLists } = data.settings
  for (const profile of profiles) {
    if (!profile || typeof profile !== 'object') {
      throw new ChangeError('Invalid profile.')
    }
    delete profile.pauseUntil
  }
  Object.assign(config, { profiles, devices, clients, historyHours, deviceStats, customLists })
}
