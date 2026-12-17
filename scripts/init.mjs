import { randomBytes } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { parseEnv } from 'node:util'
import { isAdminToken } from '../public/lib.js'

const production = process.argv.includes('--production')
const file = production ? '.env.production-secret' : '.dev.vars'
try {
  writeFileSync(file, 'ADMIN_TOKEN=' + randomBytes(32).toString('hex') + '\n', {
    flag: 'wx',
    mode: 0o600,
  })
  console.log(
    production
      ? 'Created .env.production-secret. Save ADMIN_TOKEN in your password manager before deploying.'
      : 'Created .dev.vars. Use its ADMIN_TOKEN to sign in locally.',
  )
} catch (error) {
  if (error.code !== 'EEXIST') {
    throw error
  }
  if (production) {
    throw new Error('Refusing to overwrite .env.production-secret. Check the file before deploying.', {
      cause: error,
    })
  }
  const { ADMIN_TOKEN } = parseEnv(readFileSync(file, 'utf8'))
  if (!isAdminToken(ADMIN_TOKEN ?? '')) {
    throw new Error(
      'Set ADMIN_TOKEN in .dev.vars to at least 32 printable ASCII characters without spaces. The file was left unchanged.',
      { cause: error },
    )
  }
  console.log('Using the existing ADMIN_TOKEN in .dev.vars.')
}
