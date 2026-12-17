# Deploy Orange Hole to Cloudflare

[Back to Orange Hole](../README.md)

The dashboard and DoH work without Spectrum. The project uses [Workers](https://developers.cloudflare.com/workers/platform/pricing/), [D1](https://developers.cloudflare.com/d1/platform/pricing/) and a [Durable Object](https://developers.cloudflare.com/durable-objects/platform/pricing/) for UDP forwarding. Large list imports can exceed the [CPU budget on Workers Free](https://developers.cloudflare.com/workers/platform/limits/). Plan for Workers Paid if you enable community lists. Even cache hits use D1.

## 1. Create the database

Run these commands from the project directory with Node.js 24+ and [pnpm 11](https://pnpm.io/installation). Verify the account shown by `whoami` before creating any resources.

```sh
pnpm install --frozen-lockfile
pnpm run check
pnpm exec wrangler login
pnpm exec wrangler whoami
cp -n wrangler.jsonc wrangler.production.jsonc
pnpm exec wrangler d1 create orange-hole --no-update-config
```

In `wrangler.production.jsonc`, replace the all-zero `database_id` with the ID Wrangler printed. Keep the binding name `DB`. This file is ignored by Git.

## 2. Initialize D1 and create a production token

```sh
pnpm exec wrangler d1 migrations apply DB --remote -c wrangler.production.jsonc
pnpm run token:production
```

Open `.env.production-secret` and save the token in your password manager. Keep it separate from the local token. The command refuses to overwrite a file.

## 3. Publish the Worker

```sh
pnpm exec wrangler deploy -c wrangler.production.jsonc --secrets-file .env.production-secret
```

After a successful deploy, remove `.env.production-secret`. Open the Worker’s HTTPS URL, sign in and create a device. Use the device’s token with `https://<your-worker-host>/dns-query`. The client must send `Authorization: Bearer <device-token>` with each request. Keep the admin token out of DNS clients.

Local settings stay on your computer. To copy them, export a backup from **Tools** on the local dashboard and import it on the deployed one. Review allowed IPs and devices before restoring access. [See what the backup contains](operations.md#privacy-and-storage).

## Optional classic DNS through Spectrum

[Inbound UDP](https://developers.cloudflare.com/changelog/post/2026-12-16-inbound-udp/) is in beta. Follow the [Spectrum setup guide](https://developers.cloudflare.com/spectrum/how-to/route-traffic-to-a-worker/) to route one UDP and one TCP application to the same Worker. Use a separate hostname from the dashboard. The Wrangler listeners only configure local development.

- Pro and Business support one Worker-origin app per protocol per zone. Check Enterprise add-ons and pricing separately. Verify that both protocols reach the same address on port 53 before changing a router.
- **Spectrum IPs can change.** [Guaranteed static IPs](https://developers.cloudflare.com/spectrum/about/static-ip/) require an Enterprise add-on. Keep a recovery path if your router only accepts numeric IPs.
- Allow only a stable public source IP you control. A shared address under CGNAT can grant strangers access. Classic DNS is unencrypted and UDP source addresses can be spoofed. Test from an unauthorized network too.
- Clients must retry truncated UDP answers over TCP. Bursts can lose packets. Per-instance rate limits aren't a global spending cap. Use edge controls and monitor usage.
