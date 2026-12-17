import assert from 'node:assert/strict'
import { test } from 'node:test'
import { LIMITS, ValidationError, canonicalIp, validateConfig } from '../src/validation'

const profile = {
  id: 'p',
  name: 'P',
  ads: true,
  trackers: true,
  parental: false,
  allow: [],
  block: [],
  records: [],
}
const base = { profiles: [profile], devices: [], clients: [], historyHours: 0 }
const device = { id: 'd', name: 'D', profileId: 'p', tokenHash: '0'.repeat(64) }

void test('canonicalIp', () => {
  const cases: Array<[string, string | null]> = [
    ['192.0.2.1', '192.0.2.1'],
    ['2001:0DB8:0:0:0:0:0:1', '2001:db8::1'],
    ['::ffff:192.0.2.1', '192.0.2.1'],
    ['::ffff:c000:201', '192.0.2.1'],
    ['192.0.2.256', null],
    ['192.0.2', null],
    ['192.0.2.1.', null],
    ['192.0.2.01', null],
    ['1', null],
    ['192.0.2.0/24', null],
    ['2001:db8::/32', null],
    ['fe80::1%eth0', null],
    ['::1]:80/[', null],
    ['[::1]', null],
    [' 192.0.2.1', null],
    ['1::2::3', null],
    ['', null],
    ['example.com', null],
  ]
  for (const [input, expected] of cases) {
    assert.equal(canonicalIp(input), expected, input)
  }
})

void test('normalizes names and addresses and drops unknown fields', () => {
  const result = validateConfig({
    ...base,
    extra: 1,
    historyHours: undefined,
    profiles: [
      {
        ...profile,
        name: '  P ',
        extra: 1,
        allow: ['Example.COM.', 'example.com'],
        block: ['_dmarc.example.com'],
        records: [{ name: 'NAS', type: 'AAAA', value: '2001:DB8:0::1' }],
      },
    ],
    clients: [{ ip: '::ffff:192.0.2.1', profileId: 'p' }],
  })
  assert.deepEqual(result, {
    profiles: [
      {
        ...profile,
        allow: ['example.com'],
        block: ['_dmarc.example.com'],
        records: [{ name: 'nas', type: 'AAAA', value: '2001:db8::1' }],
      },
    ],
    devices: [],
    clients: [{ ip: '192.0.2.1', profileId: 'p' }],
    historyHours: 0,
  })
})

void test('rejects invalid configs', () => {
  const withProfile = (changes: object) => ({ ...base, profiles: [{ ...profile, ...changes }] })
  const cases: Array<[string, unknown]> = [
    ['null', null],
    ['array', []],
    ['missing lists', {}],
    ['duplicate profiles', { ...base, profiles: [profile, profile] }],
    [
      'too many profiles',
      {
        ...base,
        profiles: Array.from({ length: LIMITS.profiles + 1 }, (_, i) => ({ ...profile, id: `${i}` })),
      },
    ],
    ['profile id', withProfile({ id: 'a b' })],
    ['empty name', withProfile({ name: ' ' })],
    ['control character', withProfile({ name: 'a\nb' })],
    ['truthy flag', withProfile({ ads: 1 })],
    ['wildcard', withProfile({ block: ['*.example.com'] })],
    ['URL', withProfile({ block: ['https://example.com'] })],
    ['empty domain', withProfile({ block: [''] })],
    ['long label', withProfile({ block: [`${'a'.repeat(64)}.com`] })],
    ['long domain', withProfile({ block: [Array(64).fill('abc').join('.')] })],
    [
      'too many domains',
      withProfile({ block: Array.from({ length: LIMITS.domains + 1 }, (_, i) => `${i}.com`) }),
    ],
    ['record type', withProfile({ records: [{ name: 'a', type: 'TXT', value: 'x' }] })],
    ['v6 in an A record', withProfile({ records: [{ name: 'a', type: 'A', value: '::1' }] })],
    ['v4 in an AAAA record', withProfile({ records: [{ name: 'a', type: 'AAAA', value: '192.0.2.1' }] })],
    ['device with unknown profile', { ...base, devices: [{ ...device, profileId: 'x' }] }],
    ['device with raw token', { ...base, devices: [{ ...device, tokenHash: 'secret' }] }],
    ['duplicate device', { ...base, devices: [device, { ...device, tokenHash: '1'.repeat(64) }] }],
    ['shared token', { ...base, devices: [device, { ...device, id: 'e' }] }],
    ['client with unknown profile', { ...base, clients: [{ ip: '192.0.2.1', profileId: 'x' }] }],
    [
      'same client twice',
      {
        ...base,
        clients: [
          { ip: '192.0.2.1', profileId: 'p' },
          { ip: '::ffff:192.0.2.1', profileId: 'p' },
        ],
      },
    ],
    ['negative history', { ...base, historyHours: -1 }],
    ['fractional history', { ...base, historyHours: 0.5 }],
    ['unbounded history', { ...base, historyHours: LIMITS.historyHours + 1 }],
  ]
  for (const [name, value] of cases) {
    assert.throws(() => validateConfig(value), ValidationError, name)
  }
})
