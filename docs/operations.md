# Running Orange Hole

[Quick start](../README.md#quick-start) · [Deployment](deploy.md)

## Test a local DNS client

Follow the [quick start](../README.md#quick-start). Keep the Worker running, then configure the dashboard.

1. Open **Profiles → Default**. Under **Local records**, add an A record for `printer.home.arpa` pointing to `10.0.0.42`.
2. Keep the `ads.example.org` rule from the quick start.
3. Open **Allowed IPs** and add `127.0.0.1` to **Default**.

In another terminal, run these checks with `dig`. The first should return `10.0.0.42` and the second should show `NXDOMAIN`.

```sh
dig @127.0.0.1 -p 1053 printer.home.arpa A +short
dig @127.0.0.1 -p 1053 ads.example.org A +tcp +noall +comments
```

### Test the DoH endpoint with Bash and curl

Open **Devices → New device**, choose **Default** and save the one-time device token. The admin token is only for the dashboard and admin API. The example below uses HTTP on loopback to request the same printer record. In production, use HTTPS.

```bash
read -rsp 'Device token: ' DEVICE_TOKEN
curl -fsS 'http://127.0.0.1:8787/dns-query?dns=EgABAAABAAAAAAAAB3ByaW50ZXIEaG9tZQRhcnBhAAABAAE' \
  -H @<(printf 'Authorization: Bearer %s\n' "$DEVICE_TOKEN") | tail -c 4 | od -An -tx1
unset DEVICE_TOKEN
```

The command prints the last four bytes of the answer. Expect `0a 00 00 2a`. Never put tokens in URLs.

## How a query gets answered

1. **Authorize** the device token or source IP and load its profile.
2. **Apply rules** in order. Local records and protected zones come first. A timed pause skips only filtering. Explicit allow rules override blocks, including on an allowed parent. Next come manual blocks, built-in categories and subscribed lists.
3. **Resolve** other queries from the profile cache or via DoH. Responses from both paths undergo CNAME inspection. A blocked target blocks the original name unless the original has an explicit allow rule or blocking is paused. The resolver checks up to 16 links and rejects malformed chains. The selected provider sees the external name and query type. Client subnet and cookies are stripped.
4. **Count** the result in D1. Query history is off by default. If enabled, it records the name, time, type, decision, transport and profile for up to seven days or 50,000 entries. Turning it off clears the table. Provider backups and proxy logs have separate retention.

The [built-in filters](../src/policy.ts) are small, hand-picked starting points for ads, trackers and parental filtering. They are bundled with the Worker. Community blocklists update separately. DNS filters cannot inspect page content. DNS filtering can't separate ads served on the same hostname as content.

## Profile controls

- **DNS settings** supports Cloudflare (default), Google, Quad9 and AdGuard DNS. A distinct optional fallback receives queries on transport or HTTP failures, invalid wire responses or SERVFAIL. NXDOMAIN and empty answers are final. The primary has 2.5 seconds with fallback enabled and 4 seconds otherwise. The fallback has 4 seconds. A provider may apply its own filters even during a pause.
- **Blocked response** defaults to NXDOMAIN. NODATA returns success with no answers. Zero mode returns `0.0.0.0` for A and ANY, `::` for AAAA and NODATA for other types.
- **Pause blocking** saves an expiration time per profile. The Worker resumes automatically even if the dashboard closes. A client may still have an earlier answer cached.
- **Always allow/block** covers a domain and its subdomains. Exact rules cover one name. Regex rules use RE2 syntax against lowercase names, without a trailing dot. For example, `^track[0-9]+\.example$` matches `track12.example`. Each profile supports up to 16 expressions per action, each limited to 128 printable ASCII characters and 256 compiled instructions. Backreferences and lookaround are unsupported.
- **Local records** support A, AAAA and CNAME. Create the target address first. Aliases must end at a record in the same profile. Chains can have up to eight links. Remove dependent aliases before removing the target.

## Privacy and storage

D1 stores profiles, allowed addresses, SHA-256 hashes of device tokens and aggregate counters. A device token is shown once. Removing a device invalidates its token. Disabling the query log clears saved entries and keeps aggregate counts. Delayed writes cannot refill a cleared log. Open UDP and TCP flows may skip logging until their next access check, up to 10 seconds later. Counters can be incomplete if D1 writes fail.

With **Device statistics** enabled, D1 stores only total, blocked and error counts per registered DoH device. Enabling this adds one D1 write per DoH query. Disabling it clears the counters. Removing a device or rotating its hash clears its counters. A shared source IP cannot identify individual devices behind a router.

**Settings backup** includes the profile and access configuration, IPs, token hashes, logging settings and list URLs. It excludes raw credentials, temporary pauses, history, counters and downloaded snapshots. Restore trusted files only. Restoring can reactivate devices and change retention. Check the lists after importing and run **Update all** or **Download** for missing snapshots. Until downloaded, a list cannot filter queries.

The Worker does not print names, addresses or credentials. DNS names may still appear in memory, in database lookups and in provider logs. Prefer DoH POST to avoid encoding the query in the URL. Review your Cloudflare logging and backup settings.

## Community list updates

In **Profiles → Default → Community blocklists**, turn on a list or select **Enable all**. Each profile chooses its own subscriptions.

![Community blocklists with download status and controls](blocklists.png)

| Source | Coverage | Check interval | Upstream license |
| --- | --- | --- | --- |
| [StevenBlack Unified](https://github.com/StevenBlack/hosts) | Adware and malware | 24 hours | MIT, see individual sources |
| [KADhosts](https://github.com/FiltersHeroes/KADhosts) | Scams, phishing and fraudulent stores, especially in Poland | 48 hours | CC BY-SA 4.0 |
| [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists) | Balanced ad, tracking and malware protection | 8 hours | GPL-3.0 |

**Download** stores a shared copy without enabling it. **Update now** refreshes one list. When every list is enabled, **Update all** checks them in sequence. Active lists refresh automatically on Cloudflare. A failed update keeps the last good copy. Counts can overlap.

These lists are fetched from their maintainers and remain subject to their respective licenses.

**Add URL** accepts public HTTPS files on `raw.githubusercontent.com`, `gist.githubusercontent.com`, `cdn.jsdelivr.net`, `gitlab.com`, `small.oisd.nl`, `big.oisd.nl`, `hosts.oisd.nl`, `adaway.org` and `someonewhocares.org`. Use a direct text/plain link without credentials, redirects, query parameters or fragments. The limit is 8 MiB decoded and 300,000 unique domains per list. You can add up to eight custom lists. Each refreshes daily. For example, add `https://adaway.org/hosts.txt` and turn it on for the profile.

Accepted input includes plain domains, sinkhole hosts lines and simple `||domain^` rules. Avoid browser filter lists with exceptions, cosmetic rules or URL modifiers. A failed update preserves the last good snapshot. Removing a custom list deletes its snapshot and subscriptions across profiles.

The Worker downloads only the configured upstream files. It normalizes domains, removes duplicates within each list and ignores IP mappings that are not block rules. A changed list replaces 2,048 indexed D1 buckets in one transaction. A hash selects a bucket and an exact string comparison verifies each candidate suffix. Lookups happen before the DNS cache. Queries that reach community filtering make one additional D1 request across all selected lists. Checking CNAME targets can add one more.

A scheduled handler runs every 15 minutes. It cleans up expired history and checks at most one due list used by a profile. Failed refreshes are eligible for retry after one hour. Conditional requests can reuse unchanged snapshots. Local development uses manual updates. Disabling a list leaves the shared copy in D1.

## Operating limits

| Resource | Default behavior |
| --- | --- |
| Configuration | 32 profiles, 256 devices, 256 allowed addresses, 1 MiB request body |
| Queries | 4,096 bytes per request. UDP replies up to 512 bytes or 1,199 with EDNS |
| Transport | 40 messages per flow, 6 concurrent queries, 10 seconds idle, 60 seconds maximum lifetime |
| Cache | Up to 1,000 entries per isolate, limited by DNS TTL and capped at one hour |
| Access changes | New clients can take 10 seconds to propagate. Open flows recheck every 10 seconds |
| Query log | 100 per search page, up to 50,000 retained. Cleanup runs every 15 minutes |

Rate limits are per Worker isolate. Each authorized device or IP can send 1,200 queries per minute. After 20 failed admin attempts per minute from an IPv4 address or IPv6 /64, further invalid attempts receive HTTP 429. These limits do not cap total usage. Monitor D1 writes and configure edge protections before sharing access.

## Admin API

The admin API uses a separate Bearer token. Read the current configuration from `GET /api/config` and include its integer `revision` when replacing it with `PUT /api/config`. A missing revision returns 428. A conflicting write returns 409. Reload and reapply your changes. Use `GET /api/stats` for totals and `GET` or `DELETE` on `/api/history` for the query log.

Use `POST /api/lookup` with JSON such as `{"profileId":"default","name":"ads.example.org","type":1}` for an authenticated diagnostic. Types 1, 28 and 5 select A, AAAA and CNAME. It may contact an upstream and populate the cache. It skips history and statistics. Use `GET /api/devices/stats` for device counts.

`GET /api/history` returns the latest 500 entries. `POST /api/history` accepts a JSON object with optional `text`, `profileId`, `decision`, `transport`, numeric `type` and inclusive `from` and `to` in Unix milliseconds. Send the returned `cursor` alongside the same filters for the next 100 entries. A null cursor ends the search.

Use `GET /api/blocklists` for list status and `POST /api/blocklists?source=ID` to refresh one source. Use `stevenblack`, `kadhosts`, `hagezi` or a registered custom ID. Check the returned source’s `failed`, `busy` and `domains` fields. Downloading a list does not enable it for any profile.

To rotate the admin token, save a new random token in a password manager and enter it when prompted by `pnpm exec wrangler secret put ADMIN_TOKEN -c wrangler.production.jsonc`. Use at least 32 visible ASCII characters without spaces.
