<div align="center">
  <img src="public/favicon.svg" width="76" alt="">
  <h1>Orange Hole</h1>
  <p><strong>Pi-hole-style DNS filtering on Cloudflare Workers.</strong></p>
  <p><a href="#quick-start">Quick start</a> · <a href="docs/deploy.md">Deploy to Cloudflare</a> · <a href="docs/operations.md">User guide</a> · <a href="LICENSE">MIT</a></p>
</div>

Block ads and trackers from your own Cloudflare account. Set different rules for a laptop, a phone or a whole network, and see which rule blocked a domain. No home server required.

![Orange Hole dashboard with sample DNS activity](docs/dashboard.png)

[Mobile view](docs/mobile.png) · [Blocklist settings](docs/operations.md#community-list-updates)

## Quick start

Try it locally with Node.js 24+ and [pnpm 11](https://pnpm.io/installation) on Linux or macOS. You can test a rule without a Cloudflare account or changes to your network.

```sh
pnpm install --frozen-lockfile
pnpm run setup
pnpm run dev
```

1. Open [the dashboard](http://127.0.0.1:8787). Sign in with the value after `ADMIN_TOKEN=` in `.dev.vars`.
2. In **Profiles → Default → Always block**, add `ads.example.org`.
3. In **Tools → DNS lookup**, enter `ads.example.org` and click **Look up**. You should see **Blocked** and the matching rule.

To try a full list, open **Community blocklists** in the profile and enable [StevenBlack](https://github.com/StevenBlack/hosts), [KADhosts](https://github.com/FiltersHeroes/KADhosts) or [HaGeZi](https://github.com/hagezi/dns-blocklists). You can also [add a list by URL](docs/operations.md#community-list-updates).

## Connect a device

Access starts closed. Query logging and per-device statistics are opt-in.

- **DNS over HTTPS** — Create a device under **Devices**. Your client or proxy must send the device token in an HTTP Bearer header. URL-only clients and Android Private DNS are unsupported.
- **UDP and TCP** — Authorize the client's IP under **Allowed IPs**. Local DNS listens on `127.0.0.1:1053`. Public access requires [Cloudflare Spectrum](docs/deploy.md#optional-classic-dns-through-spectrum) and a stable source IP you control. Spectrum destination IPs can change.

[Test with a local DNS client](docs/operations.md#test-a-local-dns-client) or [deploy to Cloudflare](docs/deploy.md). Plan for Workers Paid if you use large blocklists.
