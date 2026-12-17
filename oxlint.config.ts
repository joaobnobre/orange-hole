import cloudflare from '@cloudflare/oxlint-config'
import { defineConfig } from 'oxlint'

export default defineConfig({
  extends: [cloudflare],
  overrides: [
    // Command-line scripts report setup and test results to the terminal.
    { files: ['scripts/**/*.{ts,mjs}'], rules: { 'no-console': 'off' } },
  ],
  env: cloudflare.env,
  ignorePatterns: [...cloudflare.ignorePatterns, '.wrangler/**', '.smoke-*/**'],
})
