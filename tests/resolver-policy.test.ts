import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Profile } from '../src/contracts'
import { evaluate } from '../src/policy'

const profile = (overrides: Partial<Profile> = {}): Profile => ({
  id: 'p',
  name: 'Test',
  ads: false,
  trackers: false,
  parental: false,
  allow: [],
  block: [],
  records: [],
  ...overrides,
})
const action = (name: string, overrides: Partial<Profile> = {}) =>
  evaluate(name, 1, profile(overrides)).action

void test('each category is controlled only by its own switch', () => {
  const samples = {
    ads: 'ad.doubleclick.net',
    trackers: 'www.google-analytics.com',
    parental: 'www.pornhub.com',
  } as const
  for (const [category, name] of Object.entries(samples)) {
    assert.equal(action(name), 'forward')
    assert.equal(action(name, { [category]: true }), 'block')
    const others = Object.fromEntries(Object.keys(samples).map((key) => [key, key !== category]))
    assert.equal(action(name, others), 'forward')
  }
  assert.equal(action('anything.xxx', { parental: true }), 'block')
})

void test('rules cover subdomains and match only on label boundaries', () => {
  const block = ['example.com']
  assert.equal(action('example.com', { block }), 'block')
  assert.equal(action('a.b.example.com', { block }), 'block')
  assert.equal(action('notexample.com', { block }), 'forward')
  assert.equal(action('example.com.evil.net', { block }), 'forward')
  assert.equal(action('com', { block }), 'nxdomain')
  assert.equal(action('.', { block }), 'forward')
})

void test('the allowlist beats the blocklist and categories', () => {
  const overrides = { ads: true, allow: ['doubleclick.net', 'ok.example.com'], block: ['example.com'] }
  assert.equal(action('ad.doubleclick.net', overrides), 'forward')
  assert.equal(action('ok.example.com', overrides), 'forward')
  assert.equal(action('other.example.com', overrides), 'block')
})

void test('local-only names are never forwarded, even when allowlisted', () => {
  for (const name of [
    'printer.local',
    'nas.lan',
    'db.internal',
    '1.1.168.192.in-addr.arpa',
    '5.0.20.172.in-addr.arpa',
  ]) {
    assert.equal(action(name, { allow: [name] }), 'nxdomain', name)
  }
  assert.equal(action('1.0.32.172.in-addr.arpa'), 'forward')
  assert.equal(action('8.8.8.8.in-addr.arpa'), 'forward')
  assert.equal(action('_dns.resolver.arpa'), 'nodata')
})

void test('internal records pick the matching type and do not cover subdomains', () => {
  const p = profile({
    records: [
      { name: 'host.example', type: 'A', value: '10.0.0.1' },
      { name: 'host.example', type: 'AAAA', value: 'fd00::2' },
    ],
  })
  assert.deepEqual(evaluate('host.example', 1, p), { action: 'address', ip: '10.0.0.1' })
  assert.deepEqual(evaluate('host.example', 28, p), { action: 'address', ip: 'fd00::2' })
  assert.deepEqual(evaluate('host.example', 16, p), { action: 'nodata' })
  assert.deepEqual(evaluate('sub.host.example', 1, p), { action: 'forward' })
})

void test('literal dots in labels never widen allow rules', () => {
  const rules = { allow: ['ok.example'], block: ['example'] }
  assert.equal(action(String.raw`evil\.ok.example`, rules), 'block')
  assert.equal(action(String.raw`evil\\.ok.example`, rules), 'forward')
})

void test('local names and special reverse zones never reach public DNS', () => {
  for (const name of [
    'wpad',
    'isatap',
    'nas',
    'x.service.arpa',
    '255.255.255.255.in-addr.arpa',
    '0.'.repeat(32) + 'ip6.arpa',
    '1.' + '0.'.repeat(31) + 'ip6.arpa',
  ]) {
    assert.equal(action(name), 'nxdomain')
  }
  assert.equal(evaluate('com', 2, profile()).action, 'forward')
})
