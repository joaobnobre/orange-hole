import { refreshDue } from './blocklists'
import { DurableObject } from 'cloudflare:workers'
import { PROVIDERS } from './options'
import type { Env } from './contracts'
import { authorizeClient, cleanup, handleHttp } from './api'
import { handleConnect } from './transport'

export default {
  async fetch(request, env, ctx) {
    try {
      return await handleHttp(request, env, ctx)
    } catch {
      return new Response('Service unavailable', {
        status: 503,
        headers: { 'Cache-Control': 'no-store' },
      })
    }
  },
  async connect(socket, env, ctx) {
    await handleConnect(socket, (ip, transport) => authorizeClient(env, ip, transport, ctx))
  },
  async scheduled(_controller, env) {
    await cleanup(env)
    await refreshDue(env.DB)
  },
} satisfies ExportedHandler<Env>

// A private Durable Object keeps outbound HTTP separate from Spectrum UDP ingress.

export class UdpDoh extends DurableObject<Env> {
  async fetch(request: Request) {
    if (!Object.values(PROVIDERS).includes(request.url) || request.method !== 'POST') {
      return new Response(null, { status: 403 })
    }
    return fetch(request.url, {
      method: 'POST',
      headers: {
        Accept: 'application/dns-message',
        'Content-Type': 'application/dns-message',
      },
      body: await request.arrayBuffer(),
      redirect: 'manual',
      signal: AbortSignal.timeout(4000),
    })
  }
}
