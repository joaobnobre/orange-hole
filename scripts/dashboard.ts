import { readFile } from 'node:fs/promises'
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'

export async function checkDashboard(base: string, admin: string) {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || '/usr/bin/chromium',
  })
  try {
    const page = await browser.newPage()
    page.setDefaultTimeout(5000)
    const errors: Array<string> = []
    page.on('pageerror', (error) => errors.push(error.message))
    page.on('console', (msg) => {
      if (msg.type() === 'error' && /Content Security Policy|TrustedHTML|Trusted Types/i.test(msg.text())) {
        errors.push('CSP violation')
      }
    })
    await page.goto(base)
    await page.fill('#admin-token', admin)
    await page.click('#login-submit')
    await page.waitForSelector('#app')
    await page.waitForSelector('.ring circle')
    assert.equal(await page.getAttribute('html', 'lang'), 'en')
    assert.deepEqual(await page.locator('.metric h2').allTextContents(), [
      'Total queries',
      'Blocked',
      'Cache hits',
    ])
    assert.equal(await page.locator('.legend dt').count(), 5)
    for (const width of [1280, 960, 820, 801, 375, 320]) {
      await page.setViewportSize({ width, height: 800 })
      for (const route of ['', 'ips', 'profiles', 'devices', 'history', 'tools', 'profiles/home']) {
        await page.goto(base + '/#/' + route)
        await page.waitForTimeout(200)
        assert.ok(
          await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
          route + ' overflow at ' + width,
        )
      }
    }
    const subscribed = page.waitForResponse(
      (r) => r.url().endsWith('/api/config') && r.request().method() === 'PUT',
      { timeout: 20_000 },
    )
    await page.click('#enable-lists')
    assert.ok((await subscribed).ok())
    for (const id of ['kadhosts', 'stevenblack', 'hagezi']) {
      await page.waitForSelector('#source-' + id + ':checked')
    }
    await page.fill('#record-name', 'office.home.arpa')
    await page.fill('#record-value', '10.1.2.3')
    const saved = page.waitForResponse(
      (r) => r.url().endsWith('/api/config') && r.request().method() === 'PUT',
    )
    await page.click('#record-submit')
    assert.ok((await saved).ok())
    const save = async (selector: string) => {
      const response = page.waitForResponse(
        (r) => r.url().endsWith('/api/config') && r.request().method() === 'PUT',
      )
      await page.click(selector)
      assert.ok((await response).ok(), selector)
      await page.waitForTimeout(100)
    }
    await page.selectOption('#duration', '30')
    await save('#pause')
    await page.waitForSelector('.pause-note')
    await save('#pause')
    await page.selectOption('#primary', 'google')
    await page.selectOption('#fallback', 'quad9')
    await page.selectOption('#mode', 'zero')
    await save('#save-dns')
    await page.selectOption('#pattern-kind', 'blockRegex')
    await page.fill('#pattern', String.raw`^tracker[0-9]+\.example$`)
    await save('#add-pattern')
    const rule = page.getByRole('button', { name: /^Remove .*tracker/ })
    assert.ok(await rule.evaluate((node) => node.scrollHeight <= node.clientHeight))
    await page.fill('#record-name', 'alias.home.arpa')
    await page.selectOption('#record-type', 'CNAME')
    await page.fill('#record-value', 'office.home.arpa')
    await save('#record-submit')
    await page.click('#new-list')
    await page.fill('#list-title', 'Extra list')
    await page.fill('#list-url', 'https://raw.githubusercontent.com/extra/test/main/list')
    await save('dialog button.primary')
    await page.click('input[id^="source-custom"]')
    await page.waitForSelector('input[id^="source-custom"]:checked:not(:disabled)', { timeout: 15_000 })
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
    await page.click('#nav-tools')
    for (const [name, expected] of [
      ['tracker5.example', 'Regex block'],
      ['1.extra.example.org', 'Extra list'],
      ['alias.home.arpa', '10.1.2.3'],
      ['remote.example.org', 'google'],
    ]) {
      await page.fill('#lookup-name', name)
      await page.click('#lookup-submit')
      await page.locator('.lookup-result').getByText(expected, { exact: false }).first().waitFor()
    }
    const download = page.waitForEvent('download')
    await page.click('#export')
    const data = await readFile(await (await download).path())
    assert.ok(!data.toString().includes(admin))
    await page.click('#import')
    await page.setInputFiles('#backup-file', {
      name: 'test.json',
      mimeType: 'application/json',
      buffer: data,
    })
    await save('dialog button.danger')
    await page.waitForSelector('dialog', { state: 'hidden' })
    await page.click('#nav-history')
    await page.waitForSelector('#history-results table')
    await page.fill('#filter-text', 'printer.test')
    await page.selectOption('#filter-transport', 'udp')
    await page.click('#apply-filters')
    await page.waitForSelector('#history-results table')
    assert.ok(!(await page.locator('#history-results').innerText()).includes('large.example'))
    await page.goto(base + '/#/profiles/home')
    await page.waitForSelector('#update-lists:not(:disabled)')
    await page.selectOption('#mode', 'nxdomain')
    await save('#save-dns')
    console.log('Pause, providers, regex, custom URL, local alias, lookup, export/restore and log filters OK')
    await page.goto(base + '/#/devices')
    await save('#device-stats')
    await page.waitForSelector('#device-stats:checked')
    await page.click('#new-device')
    await page.fill('#new-device-name', 'Smoke')
    await page.getByRole('button', { name: 'Create and generate token' }).click()
    const token = await page.inputValue('#device-token')
    assert.ok(/^[a-f0-9]{64}$/.test(token))
    await page.getByRole('button', { name: 'I saved the token' }).click()
    assert.equal(await page.locator('#device-token').count(), 0)
    await page.click('#lock')
    await page.waitForSelector('#login')
    assert.equal(await page.inputValue('#admin-token'), '')
    assert.deepEqual(errors, [])
    console.log('Dashboard login, desktop/mobile navigation, record PUT, device creation and lock OK')
  } finally {
    await browser.close()
  }
}

// Start with the untouched D1 seed, follow the README and return the one-time
// device credential directly to the loopback test. Never print it.
export async function firstRun(base: string, admin: string) {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || '/usr/bin/chromium' })
  try {
    const page = await browser.newPage({ viewport: { width: 375, height: 800 } })
    page.setDefaultTimeout(5000)
    const save = async (selector: string) => {
      const saved = page.waitForResponse(
        (r) => r.url().endsWith('/api/config') && r.request().method() === 'PUT',
      )
      await page.click(selector)
      assert.ok((await saved).ok())
    }
    await page.goto(base)
    await page.fill('#admin-token', admin)
    await page.click('#login-submit')
    await page.waitForSelector('#start-title')
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
    await page.click('#nav-profiles')
    await page.getByRole('link', { name: /Default/ }).click()
    await page.fill('#block-input', 'ads.example.org')
    await save('#block-submit')
    await page.click('#nav-tools')
    await page.fill('#lookup-name', 'ads.example.org')
    await page.click('#lookup-submit')
    await page.locator('.lookup-result').getByText('Blocked', { exact: true }).waitFor()
    assert.match(await page.locator('.lookup-result').innerText(), /Always block · ads\.example\.org/)
    await page.click('#nav-profiles')
    await page.getByRole('link', { name: /Default/ }).click()
    await page.fill('#record-name', 'printer.home.arpa')
    await page.fill('#record-value', '10.0.0.42')
    await save('#record-submit')
    await page.click('#nav-ips')
    await page.fill('#client-ip', '127.0.0.1')
    await save('#client-submit')
    await page.click('#nav-devices')
    await page.click('#new-device')
    await page.fill('#new-device-name', 'First device')
    await page.getByRole('button', { name: 'Create and generate token' }).click()
    return await page.inputValue('#device-token')
  } finally {
    await browser.close()
  }
}
