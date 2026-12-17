import { pattern } from './options'
import type { Profile } from './contracts'

export type Verdict =
  | { action: 'alias'; targets: Array<string>; ip?: string }
  | { action: 'address'; ip: string }
  | { action: 'nodata' }
  | { action: 'nxdomain' }
  | { action: 'block'; reason: string; rule: string }
  | { action: 'forward'; allowed?: boolean; reason?: string; rule?: string }

// Every rule matches the domain itself and all of its subdomains.
// These are small hand-picked starter lists, not a replacement for a maintained feed.
const ADS: ReadonlySet<string> = new Set([
  '2mdn.net',
  '3lift.com',
  'adcolony.com',
  'adform.net',
  'admob.com',
  'adnxs.com',
  'adroll.com',
  'ads-twitter.com',
  'adservice.google.com',
  'adsrvr.org',
  'advertising.com',
  'amazon-adsystem.com',
  'an.facebook.com',
  'applovin.com',
  'bidswitch.net',
  'casalemedia.com',
  'criteo.com',
  'criteo.net',
  'doubleclick.net',
  'googleadservices.com',
  'googlesyndication.com',
  'gumgum.com',
  'inmobi.com',
  'media.net',
  'mopub.com',
  'openx.net',
  'outbrain.com',
  'popads.net',
  'propellerads.com',
  'pubmatic.com',
  'rubiconproject.com',
  'sharethrough.com',
  'smartadserver.com',
  'taboola.com',
  'teads.tv',
  'unityads.unity3d.com',
  'vungle.com',
  'yieldmo.com',
])

const TRACKERS: ReadonlySet<string> = new Set([
  '2o7.net',
  'agkn.com',
  'analytics.tiktok.com',
  'analytics.twitter.com',
  'api.amplitude.com',
  'api.mixpanel.com',
  'api.segment.io',
  'api2.amplitude.com',
  'bat.bing.com',
  'bluekai.com',
  'cdn.mxpnl.com',
  'cdn.segment.com',
  'chartbeat.net',
  'clarity.ms',
  'crwdcntrl.net',
  'ct.pinterest.com',
  'demdex.net',
  'edge.fullstory.com',
  'everesttech.net',
  'google-analytics.com',
  'googletagmanager.com',
  'heapanalytics.com',
  'hotjar.com',
  'hotjar.io',
  'krxd.net',
  'mc.yandex.ru',
  'moatads.com',
  'nr-data.net',
  'omtrdc.net',
  'pixel.facebook.com',
  'px.ads.linkedin.com',
  'quantcount.com',
  'quantserve.com',
  'rlcdn.com',
  'rs.fullstory.com',
  'scorecardresearch.com',
  'script.crazyegg.com',
  'snap.licdn.com',
  'static.chartbeat.com',
  'tapad.com',
  'tr.snapchat.com',
])

const PARENTAL: ReadonlySet<string> = new Set([
  // Adult-only TLDs
  'adult',
  'porn',
  'sex',
  'xxx',
  // Adult content
  'adultfriendfinder.com',
  'ashleymadison.com',
  'bongacams.com',
  'brazzers.com',
  'cam4.com',
  'chaturbate.com',
  'e-hentai.org',
  'eporner.com',
  'fansly.com',
  'livejasmin.com',
  'nhentai.net',
  'onlyfans.com',
  'phncdn.com',
  'playboy.com',
  'pornhub.com',
  'redtube.com',
  'spankbang.com',
  'stripchat.com',
  'tube8.com',
  'xhamster.com',
  'xnxx.com',
  'xvideos.com',
  'youporn.com',
  // Gambling
  '888casino.com',
  'bet365.com',
  'betfair.com',
  'betway.com',
  'bovada.lv',
  'draftkings.com',
  'fanduel.com',
  'pokerstars.com',
  'stake.com',
])

// Names that only mean something on the local network. Forwarding them would tell the
// upstream about internal hosts and could never produce a useful answer.
const LOCAL_ZONES: ReadonlySet<string> = new Set([
  'service.arpa',
  '255.255.255.255.in-addr.arpa',
  '0.'.repeat(32) + 'ip6.arpa',
  '1.' + '0.'.repeat(31) + 'ip6.arpa',
  'home.arpa',
  'internal',
  'invalid',
  'lan',
  'local',
  'localhost',
  'onion',
  'test',
  '0.in-addr.arpa',
  '10.in-addr.arpa',
  '127.in-addr.arpa',
  '254.169.in-addr.arpa',
  '168.192.in-addr.arpa',
  ...Array.from({ length: 16 }, (_, i) => `${i + 16}.172.in-addr.arpa`),
  ...Array.from({ length: 64 }, (_, i) => `${i + 64}.100.in-addr.arpa`),
  'c.f.ip6.arpa',
  'd.f.ip6.arpa',
  '8.e.f.ip6.arpa',
  '9.e.f.ip6.arpa',
  'a.e.f.ip6.arpa',
  'b.e.f.ip6.arpa',
])

/** The name itself followed by each parent domain, up to the TLD. */
export function lineage(name: string): Array<string> {
  const domains = [name]
  // parseQuery escapes literal dots and backslashes within a label.
  for (let i = 0; i < name.length; i++) {
    if (name[i] === '\\') {
      i++
    } else if (name[i] === '.') {
      domains.push(name.slice(i + 1))
    }
  }
  return domains
}

/**
 * Precedence: internal records, local-only zones, allowlist, blocklist, curated categories.
 *
 * Expects names as parseQuery and validateConfig produce them: lowercase, no trailing dot.
 * Profiles are parsed afresh for each query, so lists are scanned once instead of indexed.
 */
export function evaluate(name: string, type: number, profile: Profile): Verdict {
  const records = profile.records.filter((record) => record.name === name)
  if (records.length) {
    // The name is ours, so other types get an empty answer instead of leaking upstream.
    const wanted = type === 1 ? 'A' : type === 28 ? 'AAAA' : undefined
    const targets: Array<string> = []
    let current = records
    while (current[0]?.type === 'CNAME') {
      if (targets.length >= 8) {
        throw new Error('Invalid alias')
      }
      const target = current[0].value
      targets.push(target)
      if (type === 5) {
        break
      }
      current = profile.records.filter((item) => item.name === target)
    }
    if (targets.length) {
      const address = current.find((item) => item.type === wanted || (type === 255 && item.type !== 'CNAME'))
      return { action: 'alias', targets, ip: address?.value }
    }
    const record = type === 255 ? records[0] : records.find((candidate) => candidate.type === wanted)
    return record ? { action: 'address', ip: record.value } : { action: 'nodata' }
  }

  // RFC 9462: never forward, or clients discover the upstream resolver and bypass this one.
  const domains = lineage(name)
  if (domains.includes('resolver.arpa')) {
    return { action: 'nodata' }
  }
  const inCurated = (rules: ReadonlySet<string>) => domains.some((domain) => rules.has(domain))

  if (name !== '.' && domains.length === 1 && [1, 28, 64, 65].includes(type)) {
    return { action: 'nxdomain' }
  }
  if (inCurated(LOCAL_ZONES)) {
    return { action: 'nxdomain' }
  }

  if ((profile.pauseUntil ?? 0) > Date.now()) {
    return { action: 'forward', allowed: true, reason: 'Blocking paused' }
  }
  for (const side of ['allow', 'block'] as const) {
    const exact = side === 'allow' ? profile.allowExact : profile.blockExact
    const regex = side === 'allow' ? profile.allowRegex : profile.blockRegex
    const suffix = profile[side].find((rule) => domains.includes(rule))
    const match = exact?.includes(name)
      ? { reason: 'Exact ' + side, rule: name }
      : suffix
        ? { reason: 'Always ' + side, rule: suffix }
        : undefined
    const expression = match ? undefined : regex?.find((rule) => pattern(rule).test(name))
    const hit = match ?? (expression ? { reason: 'Regex ' + side, rule: expression } : undefined)
    if (hit) {
      return side === 'allow' ? { action: 'forward', allowed: true, ...hit } : { action: 'block', ...hit }
    }
  }
  for (const [enabled, rules, reason] of [
    [profile.ads, ADS, 'Ads'],
    [profile.trackers, TRACKERS, 'Trackers'],
    [profile.parental, PARENTAL, 'Parental controls'],
  ] as const) {
    const rule = enabled && domains.find((domain) => rules.has(domain))
    if (rule) {
      return { action: 'block', reason, rule }
    }
  }
  return { action: 'forward' }
}
