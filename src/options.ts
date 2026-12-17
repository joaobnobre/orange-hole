import { RE2JS } from 're2js'

export const PROVIDERS = {
  cloudflare: 'https://cloudflare-dns.com/dns-query',
  google: 'https://dns.google/dns-query',
  quad9: 'https://dns.quad9.net/dns-query',
  adguard: 'https://dns.adguard-dns.com/dns-query',
}
export type Provider = keyof typeof PROVIDERS

// Keep only compiled programs, never a request, matcher or its input.
const programs = new Map<string, RE2JS>()
export function pattern(expression: string) {
  let program = programs.get(expression)
  if (!program) {
    if (!expression || expression.length > 128 || /[^\u0020-\u007e]/.test(expression)) {
      throw new Error('Invalid expression')
    }
    program = RE2JS.compile(expression)
    if (program.programSize() > 256) {
      throw new Error('Expression too complex')
    }
    if (programs.size >= 128) {
      programs.clear()
    }
    programs.set(expression, program)
  }
  return program
}
