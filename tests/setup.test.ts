import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

void test('local setup generates one private token and never replaces an existing file', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'orange-hole-'))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const file = join(cwd, '.dev.vars')
  const run = () => spawnSync(process.execPath, [resolve('scripts/init.mjs')], { cwd, encoding: 'utf8' })
  const initial = run()
  assert.equal(initial.status, 0)
  const text = readFileSync(file, 'utf8')
  assert.match(text, /^ADMIN_TOKEN=[a-f0-9]{64}\n$/)
  assert.equal(statSync(file).mode & 0o777, 0o600)
  assert.ok(!initial.stdout.includes(text.slice(12).trim()))
  assert.equal(run().status, 0)
  assert.equal(readFileSync(file, 'utf8'), text)
  const prod = () =>
    spawnSync(process.execPath, [resolve('scripts/init.mjs'), '--production'], { cwd, encoding: 'utf8' })
  assert.equal(prod().status, 0)
  const secret = join(cwd, '.env.production-secret')
  const productionToken = readFileSync(secret, 'utf8')
  assert.notEqual(productionToken, text)
  assert.equal(statSync(secret).mode & 0o777, 0o600)
  assert.notEqual(prod().status, 0)
  assert.equal(readFileSync(secret, 'utf8'), productionToken)
  for (const invalid of [
    'OTHER=value',
    'ADMIN_TOKEN=short',
    'ADMIN_TOKEN="spaces are not valid in an admin token"',
  ]) {
    writeFileSync(file, invalid)
    assert.notEqual(run().status, 0)
    assert.equal(readFileSync(file, 'utf8'), invalid)
  }
})
