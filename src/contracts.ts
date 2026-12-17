import type { Provider } from './options'
import type { SourceId } from './blocklists'
export interface Profile {
  id: string
  name: string
  ads: boolean
  trackers: boolean
  parental: boolean
  sources?: Array<SourceId>
  allowExact?: Array<string>
  blockExact?: Array<string>
  allowRegex?: Array<string>
  blockRegex?: Array<string>
  pauseUntil?: number
  mode?: 'nxdomain' | 'zero' | 'nodata'
  upstream?: Provider
  fallback?: Provider
  allow: Array<string>
  block: Array<string>
  records: Array<{ name: string; type: 'A' | 'AAAA' | 'CNAME'; value: string }>
}
export interface Config {
  customLists?: Array<{ id: string; title: string; url: string }>
  deviceStats?: boolean
  profiles: Array<Profile>
  devices: Array<{ id: string; name: string; profileId: string; tokenHash: string }>
  clients: Array<{ ip: string; profileId: string }>
  historyHours: number
}
export type Transport = 'udp' | 'tcp' | 'doh'
export interface Result {
  wire: Uint8Array
  name: string
  type: number
  decision: 'blocked' | 'local' | 'cached' | 'forwarded' | 'error'
}
export interface Env {
  DB: D1Database
  UDP_DOH?: DurableObjectNamespace
  ADMIN_TOKEN?: string
  ASSETS: Fetcher
}
export type Exchange = (wire: Uint8Array) => Promise<Uint8Array | null>
