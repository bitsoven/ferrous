# Ferrous

A self-hosted DNS filter in Rust, aiming to be lighter and faster than Pi-hole
and AdGuard Home while reusing their blocklists and adding household-safety
features neither has. The rules binding every change are in
[RULES.md](RULES.md).

## Status

Implemented and covered by the test suite unless noted below.

**Forwarding** — UDP and TCP serving, plain-DNS upstreams with TCP retry on
truncation.

**Blocking engine**
- parsers for hosts-file, Adblock-Plus syntax and plain domain lists on one
  shared line reader; one internal representation (exact domain, `*` wildcard,
  regex)
- custom domain-suffix trie for exact/subdomain matching, criterion-benchmarked
- allowlist (exact + `*` wildcard + `@@` list exceptions) overriding blocks
- subscriptions with per-list refresh interval, local-file sources, and
  Pi-hole `adlists.list` import
- default bundle: StevenBlack unified hosts + AdGuard DNS filter + OISD small
- custom rules (`/api/rules`): exact domains, `*` wildcards, `||domain^`,
  `/regex/`, `@@` allow exceptions, and `$important`, `$badfilter`,
  `$dnstype`, `$client` (IP/CIDR) and `$denyallow` modifiers; validated on
  create/update and applied live. Precedence: pause → `$important` blocks →
  custom `@@`/global allowlist → ordinary custom blocks → service blocks →
  lists/tracking/quota. Query log records custom blocks as `rule:custom`
  (category `custom`).
- curated blocklist presets (`/api/presets`): 18 maintained public lists
  (AdGuard, StevenBlack, OISD, HaGeZi, EasyPrivacy, Peter Lowe, Phishing Army,
  URLhaus mirror) grouped by ads/tracking/security/adult/gambling/social;
  installed through the normal list subscription flow. No runtime fetch of the
  catalog.
- blocking modes (`/api/blocking`): `default` (NULL `0.0.0.0`/`::`),
  `nxdomain`, `refused`, or `custom` IPv4/IPv6 addresses, applied live to every
  blocked path (lists, services, rules, pause, quotas).

**Resolver**
- response cache with correct TTL decrement/expiry, LRU-bounded, `cache_capacity`
  (default 10,000; `0` disables). Block decisions run before the cache.
- SQLite query log with bounded retention (1–365 days, default 7), batched writes
  off the query path, drop-and-count under overload, graceful drain on shutdown.
  All-time totals are maintained by the writer in shared counters and daily
  stats rollups are updated in the same transaction, so dashboard/status
  refresh does not rescan the query log.
- DNS-over-TLS and DNS-over-HTTPS serving from one PEM certificate/key, with
  hickory setting ALPN (`dot` / `h2`) and matching the exact DoH path.
- encrypted upstreams: an ordered list mixing plain UDP, DoT
  (`tls://ADDR#SERVER_NAME`) and DoH (`https://…/dns-query`), with optional
  extra CA roots. DoT opens a fresh TLS connection per query (documented
  shortcut); reuse is not implemented yet.
- runtime DNS settings (`GET`/`PUT /api/dns`, full replacement, persisted in
  the state DB and seeded from `[upstream]`/`cache_capacity` on first start):
  sequential or parallel upstream racing, fallback upstreams, per-domain
  upstreams (longest suffix wins; replaces the global list for matching names,
  with fallback applied only after the selected list fails), private reverse
  servers for private `in-addr.arpa`/`ip6.arpa` PTRs, live cache
  enable/capacity/TTL clamp (`0` TTL override means off), AAAA NODATA toggle,
  client allow/disallow CIDRs, disallowed domains (REFUSED before filtering),
  per-client token-bucket rate limiting (REFUSED) and rebinding protection
  (private A/AAAA answers REFUSED unless the name is allowlisted). DNSSEC
  validation is not implemented and no toggle is exposed.
- not implemented: DoQ upstream (no stable hickory 0.26 client; unverifiable
  here).

**DHCP server (IPv4, optional)**
- built-in DHCPv4 server managed entirely in the UI/API: enable/disable, listen
  address (default `0.0.0.0:67`), dynamic range, subnet mask, gateway, lease
  time and advertised DNS servers (empty list advertises Ferrous itself).
- DISCOVER/OFFER, REQUEST/ACK/NAK (selecting, renewing, rebinding and
  INIT-REBOOT, with server-identifier checks), RELEASE, DECLINE (addresses are
  avoided for one hour) and INFORM. Static MAC to IP reservations, duplicate
  requests are idempotent, and the pool scan is bounded.
- leases persist in SQLite, survive restarts and merge into the Devices
  inventory with source `dhcp` (hostname, IP, MAC and expiry). Settings apply
  live without restarting DNS; a bind failure is logged and the API reports
  `running: false` while DNS keeps serving.
- IPv4 only: no DHCPv6. Port 67 needs root or `CAP_NET_BIND_SERVICE`; Docker
  publishes it as `67:67/udp`.

**Admin API and UI**
- axum REST API (`crates/api`): status, list CRUD + refresh, client CRUD with
  per-client list assignment, query-log pages, stats. Bearer-token auth
  (mandatory when bound off loopback), JSON errors, exact-path UI serving.
- Svelte 5 SPA (`ui/`) served from `ui/dist` by the API at `/`, organised into
  grouped hubs: **Monitor** (Dashboard with Overview/Statistics tabs, Query
  log), **Manage** (Clients & devices, Filtering with Blocklists /
  Presets & rules / Blocked services, Network with DNS settings / Encryption /
  DHCP, Guardian, WireGuard), and **System** (Backup & restore). Dashboard shows
  top queried/blocked domains and top clients and silently auto-refreshes every
  15 seconds while visible; query log has search, quick
  Block/Allow rule actions, retention and client anonymization settings;
  Filtering has Parental control / Safe Browsing / Safe Search shortcuts;
  household and per-client pauses support quick or custom timers (15m–4h or
  1–10080 minutes) with automatic expiry.
- persistent SQLite state for lists and clients; config list settings seed an
  empty database, after which the API is authoritative. Per-client assignment is
  enforced at query time and changes apply immediately.
- blocked services (`/api/services`): AdGuard Home compatible catalog (~140
  services) with per-service local-time schedules (weekday masks, same-day and
  past-midnight windows) and per-client overrides that replace the global set;
  service blocks are logged with reason `service:<id>` and category `service`.
- devices (`/api/devices`): passive inventory merging the Linux neighbor table
  (ARP/NDP over netlink), dnsmasq/ISC/Kea DHCP lease files, configured clients,
  WireGuard peers and clients seen in the query log. Shows IP, MAC, OUI vendor,
  hostname, connection, online state, 24h queries and a guessed device type;
  labels and type overrides persist in the state DB, and labels/hostnames are
  also shown beside client IPs in the query log and dashboard top clients.
  Private client IPs without a DHCP hostname get background, cached hostname
  lookups (reverse DNS via configured private reverse servers or the default
  gateway, direct mDNS and NetBIOS queries to the device); no subnet scanning.
  On non-Linux hosts only the non-neighbor sources contribute. If the netlink socket is unavailable (for example a sandbox
  without `AF_NETLINK`), discovery falls back to `/proc/net/arp` (IPv4 only)
  and logs once; the shipped systemd unit allows `AF_NETLINK`.
- device risk (`GET /api/devices/{key}/risk?days=7`): domain-level risk report
  for one device's current IP over 1–365 days: allowed/blocked risky-category
  counts, risky domains, newly seen domains, recent risky queries, daily
  activity and a spike detector (>=50 queries and >=2x the period average).
  Reads per-device/day rollups maintained by the query-log writer; only the
  recent risky rows come from the raw log via the client/category index. Any
  list category counts as risky except `ads`, `tracking`, `social` and
  internal reason categories. The **Devices** tab opens it from **Risk**;
  it is unavailable (400) while client anonymization is enabled, and reports
  only the device's current IP (DHCP IP changes split history until a stable
  device key is stored at query time).
- encryption (`/api/encryption`): DoT/DoH listener settings (listen addresses,
  DoH path, enable/disable) and certificate management via the **Encryption**
  tab. Upload a PEM certificate + key or generate a self-signed ECDSA P-256
  certificate (hostnames/IP SANs, 825 days); managed files are stored under
  `<state_db parent>/tls/` with 0700/0600 permissions, and private keys are
  write-only (never returned or logged). Listener/certificate changes restart
  the TLS listeners live and roll back on bind/validation failure; config
  `tls_listen`/`doh_listen`/`tls_cert`/`tls_key`/`doh_path` seed first run.
  ACME/Let's Encrypt and DoQ are not implemented.
- backup & restore (`/api/backup`, `/api/backup/restore`): versioned
  `ferrous-backup` v1 JSON of non-secret configuration (lists, clients with
  list/quotas/services overrides, guardian alert categories, global blocked
  services, custom rules, blocking mode, rewrites, Safe Search, DNS settings,
  DHCP settings/static leases, query-log settings, device overrides). Excludes
  users/sessions, API token, WireGuard settings/keys, alert webhook URL,
  query-log history, dynamic DHCP leases/cache and pause state. Restore
  validates the whole document before writing, replaces managed configuration
  in one SQLite transaction, resyncs runtime state live, and reports restored
  counts (plus `restartRequired` if a runtime apply failed). The **Backup** tab
  downloads backups and restores them via file preview + confirmation.
- query-log rows have **Block** / **Allow** quick actions that open a
  prefilled rule dialog (`||domain^` / `@@||domain^`) and save through
  `/api/rules`; the **Filters** presets tab has **Parental control**,
  **Safe Browsing** and **Safe Search** shortcut cards that install the
  curated `adult` / `security` preset lists and toggle Safe Search.

**Guardian Mode**
- lists carry a `category` and an `action`: `block` lists block matches, `track`
  lists only classify traffic so quotas can meter it.
- per-client, per-category quotas in minutes/day with weekday masks; usage is
  clustered from query-log timestamps at query time (no desyncing timer),
  resets at local midnight, and approved time requests raise the day's budget.
- one-tap pause per client and household-wide, applied before lists and even
  allowlists.
- repeated attempts in `alert_categories` send a JSON webhook
  (`blocked_attempt`) and repeated allowed hits in tracked alert categories
  send `risky_activity` (`allowed: true`), with threshold, window and cooldown;
  defaults are `adult`, `security`, `gambling` and `proxy`; time requests also
  notify the webhook. Delivery never blocks DNS.
- `/request.html` lets a device ask for more time without the admin token; the
  Guardian tab approves or denies.

**WireGuard (DNS-only)**
- embedded WireGuard endpoint (`boringtun`) carrying DNS for tunnel peers,
  configured **entirely in the WireGuard tab**: listen address, virtual DNS IP,
  server key pair (generated there) and enable/disable. Changes apply live —
  the endpoint rebinds without a restart. Peers are created there too (the
  phone's private key and profile are shown exactly once). The peer's
  `tunnel_ip` is its identity, so the same blocklists, allowlists, pauses and
  Guardian quotas apply off-network with no extra rules. `[wireguard]` in the
  config file is optional and only seeds an empty state database.
- client tunnel configuration: `AllowedIPs = <dns_ip>/32`, so only DNS is routed
  to Ferrous.
- not implemented: full exit-node mode (route all device traffic). That needs a
  TUN device, NAT and root; it is a deployment mode, not required for filtering,
  and is documented as the distinction rather than pretended to exist.

### Not yet verified

No benchmark number in this repository is estimated. Still outstanding:
- competitor benchmark on a Pi Zero 2 W (`bench/`)
- classification matching Pi-hole for the same lists on a 500-ad / 500-clean
  set; the harness is `crates/core/tests/real_lists.rs` (ignored by default
  because it downloads the live lists) and the Pi-hole side has not been run
- a week as the household's DNS server with zero noticed regressions
- a first-time user doing add-client → assign-list → read-log through the UI
  alone; the UI has been browser-tested against a mock API and the real stack
  verified over HTTP, not by a human click-through
- a 2-hour quota blocking at the mark, resetting at midnight and instant pause
  under real household use (covered by unit and end-to-end tests, not by lived
  use)
- a physical phone on an unrelated network; the tunnel is covered by an
  in-process WireGuard client test that handshakes, blocks a listed domain,
  forwards a clean one, and has a per-client pause applied by tunnel IP

## Layout

```
crates/core        DNS engine: config, upstream exchange, serving, filtering
crates/blocklist   format parsers, domain-suffix trie, matcher
crates/api         axum REST API + UI static serving
crates/cli         the `ferrous` binary
ui/                Svelte admin SPA (build to ui/dist)
bench/             comparison benchmark scripts and method
```

## Run

```sh
cp ferrous.example.toml ferrous.toml   # edit listen/upstream/lists
cargo run --release -- --config ferrous.toml
dig @127.0.0.1 -p 5300 example.com A
```

With `default_lists = true` the three default lists are subscribed on first
start (failure to fetch one is logged and the rest still load; a failed refresh
keeps the previous rules). Port 53 needs root or `CAP_NET_BIND_SERVICE`. The
example uses 5300 because macOS mDNS already owns 5353.

Remote subscriptions never delay startup: DNS and the admin API start
immediately, while HTTP(S) lists are fetched, parsed off the async runtime and
installed in the background. Local-file lists load synchronously before the
listeners bind. After a successful load each remote list's compiled matcher is
saved to `<state_db>.cache/<list_id>.bin`; on the next start those snapshots are
restored before binding so filtering is active immediately, and a list is only
fetched again once its `interval_hours` has elapsed (or when refreshed from the
UI/API). Delete the cache directory to force a cold load.

The query log is off until `query_log = "/path/queries.db"` is set; inspect it
with `sqlite3 queries.db 'select ts,name,blocked from queries order by id desc
limit 20'`. Blocked queries are logged with `blocked = 1`. Retention defaults to
`query_log_retention_days` (1..=365 days; there is no unbounded mode) on first
run, then persists in the state database and can be changed live with
`GET`/`PUT /api/querylog/settings` (`{ "retentionDays": 7,
"anonymizeClients": false }`). Pruning runs hourly and whenever the retention
setting changes; shortened retention removes older rows on the next write.
Daily stats rollups cover the last N local calendar days including today. With
`anonymizeClients` on, query-log clients and stats top-client keys are masked on
read (IPv4 last octet zeroed, e.g. `192.168.1.42` -> `192.168.1.0`; IPv6 keeps
its /64, e.g. `2001:db8:1:2:3:4:5:6` -> `2001:db8:1:2::`; unparsable values
become `unknown`). `GET /api/querylog` also accepts `q=<text>` (trimmed, up to
200 characters) for a case-insensitive substring match on domain, client IP or
reason; `%` and `_` are matched literally. `GET /api/stats?days=N` returns
`days`, `topBlocked`, `topQueried` (most queried domains, blocked or not) and
`topClients` (all queries; keys are masked when anonymization is on).

The Devices tab builds its inventory passively, so on a Linux host the Pi must
share the LAN's broadcast domain with the devices for ARP/NDP MAC addresses to
appear. Leases served by Ferrous's own DHCP server are included automatically;
to merge an external server's leases, point
`dhcp_lease_files` at your dnsmasq/ISC/Kea lease file (when unset, the common
paths `/var/lib/misc/dnsmasq.leases`, `/var/lib/dhcp/dhcpd.leases` and
`/var/lib/kea/kea-leases4.csv` are tried if present). For private IPs with no
lease hostname, Ferrous also tries background hostname discovery: configured
`privateReverseServers`, the default gateway's DNS, direct mDNS and NetBIOS
queries to the device. Devices that do not answer any of these (for example
phones with private addresses asleep or blocking local queries) show only the
IP Ferrous sees until you give them a label on the Devices tab; labels then
appear in the query log and dashboard top clients too.

DoT/DoH are off until a certificate and listener addresses are configured in
the **Encryption** tab (or `/api/encryption`): upload a PEM certificate/key or
generate a self-signed one there, then set the DoT/DoH listen addresses and DoH
path. The config keys `tls_listen`, `doh_listen`, `tls_cert`, `tls_key` and
`doh_path` only seed the first run. For a local test certificate outside the
UI:

```sh
cargo run -p ferrous-core --example gen-cert -- /tmp/ferrous-certs
# seed tls_listen / doh_listen / tls_cert / tls_key in ferrous.toml on a fresh DB,
# or upload /tmp/ferrous-certs/cert.pem and key.pem in the Encryption tab
curl --cacert /tmp/ferrous-certs/cert.pem --http2 \
  -H 'content-type: application/dns-message' --data-binary @query.bin \
  https://localhost:8443/dns-query
openssl s_client -connect 127.0.0.1:8530 -servername localhost -alpn dot \
  -CAfile /tmp/ferrous-certs/cert.pem -verify_return_error -brief </dev/null
```

Admin UI and API are off until `api_listen` and `state_db` are set (see the
example config). Build the UI once, then point `ui_dir` at it:

```sh
cd ui && npm ci && npm run build   # writes ui/dist
# state_db = "/var/lib/ferrous/state.db"
# api_listen = "127.0.0.1:5301"
# ui_dir = "ui/dist"
```

Open `http://127.0.0.1:5301/` for the dashboard, lists, clients, query log and
stats. Client entries assign lists by source IP; IPs with no entry use every
enabled list.

Admin access is username/password (Argon2id hashes, HttpOnly `SameSite=Strict`
session cookie, seven days, logout in the UI):

```sh
ferrous users add    --state-db /var/lib/ferrous/state.db --username admin
ferrous users passwd --state-db /var/lib/ferrous/state.db --username admin
ferrous users list   --state-db /var/lib/ferrous/state.db
```

For containers and scripts, `--password-stdin` reads the password from stdin
(no confirmation prompt) instead of a TTY prompt.

If you were using `api_token` only, the UI will now ask for a username and
password you have not created yet — run `ferrous users add` once; the token keeps
working for scripts.

A non-loopback `api_listen` refuses to start unless there is at least one user
or an `api_token`. With neither, the API is usable only from loopback and logs a
warning. Keep the admin UI on loopback (for example through an SSH tunnel) or put
it behind an HTTPS reverse proxy; set `api_cookie_secure = true` when served over
HTTPS so the session cookie carries the `Secure` attribute (default is `false`
for local HTTP). Creating the first user while the API is already running in
open mode takes effect after a restart (`systemctl restart ferrous`, or restart
the container/process) so login becomes required. `api_token` remains supported
as a bearer token for scripts and automation; the UI uses the session cookie and
never stores the token.

Guardian Mode lives in the same UI: the Guardian tab has the household pause
switch, alert info and pending time requests; per-client pause toggles and
quotas are on the Clients tab. Pauses are indefinite through
`PATCH /api/guardian { "householdPaused": true|false }` and
`PATCH /api/clients/{id} { "paused": true|false }`, which clear any timer.
Timed pauses use `POST /api/guardian/pause` or
`POST /api/clients/{id}/pause` with `{ "minutes": N }` (integer 1..=10080), and
`DELETE` on the same path resumes immediately; both return the updated
`GuardianView`/`ClientView`, whose `householdPausedUntilUnix`/`pausedUntilUnix`
is the expiry Unix timestamp (`null` for indefinite pauses or while inactive).
An expired timer stops blocking automatically without a restart and reports
`paused: false` with a `null` expiry. Quotas need `query_log` enabled (usage is
derived from query timestamps). Devices can ask for more time at
`http://<ferrous>:5301/request.html`; approved minutes raise that day's budget.
Attempt alerts (`blocked_attempt`) and allowed tracked-category alerts
(`risky_activity`) and time-request notifications are POSTed as JSON to
`alert_webhook` when configured.

For devices that leave the network, open the **WireGuard** tab: set the listen
address (`0.0.0.0:51820`) and a virtual DNS IP (`10.64.0.1`), enable it, then add
a peer. The tab returns the phone's `[Interface]`/`[Peer]` profile; give the peer
a `tunnel_ip` that matches a Client entry so per-device rules apply. The
phone's WireGuard config uses `Endpoint = <host>:51820`, the peer key pair, and
`AllowedIPs = 10.64.0.1/32` — only DNS is tunnelled. Quotas, pauses and lists
then apply through the tunnel exactly as on the LAN. This is DNS-only mode; a
full exit node (all traffic) is not implemented.

## Rewrites and Safe Search

DNS rewrites and the Safe Search switch are stored in `state_db` and apply live
without a restart. Query order is household/client pause, then explicit
rewrites, then Safe Search, then blocklists/services and the normal
cache/upstream path. Rewritten queries therefore bypass blocklists and the cache
(and are never cached), while a paused client still gets the pause answer.
Rewritten queries are logged with `blocked = false` and reason `rewrite` or
`safesearch` (category `null`).

Rewrites use these endpoints (all JSON is camelCase):

- `GET /api/rewrites` → `[{ "id": 1, "domain": "nas.home.lan", "answer": "192.168.1.10", "kind": "A", "createdUnix": 1700000000 }]`
- `POST /api/rewrites` body `{ "domain": "nas.home.lan", "answer": "192.168.1.10", "kind": "A" }`
  (`kind` is inferred when omitted: IPv4 → `A`, IPv6 → `AAAA`, hostname → `CNAME`;
  mismatched/invalid input is `400`, duplicate `(domain, kind)` is `409`).
- `PATCH /api/rewrites/{id}` body `{ "domain"?, "answer"?, "kind"? }`; changing
  `answer` without `kind` re-infers the kind (`404` for unknown ids).
- `DELETE /api/rewrites/{id}` → `{ "ok": true }`.

Domains and CNAME targets are normalized to lowercase without a trailing dot.
A wildcard is only allowed as the leftmost label (`*.home.lan`) and matches one
or more subdomain labels, never the apex. Exact domains beat wildcards; among
wildcards the longest suffix wins, with lexicographic order breaking ties. A
domain may have both `A` and `AAAA` records. Matching address records answer
the matching query type locally (authoritative `NOERROR`, TTL 60); other query
types forward normally (for a CNAME rewrite, non-address types still get the
CNAME). A CNAME rewrite answers `CNAME original → target` and, for `A`/`AAAA`
queries, resolves the target upstream and appends its address records (TTL from
upstream). If the target lookup fails or returns no address, the CNAME answer
alone is returned.

Safe Search is controlled by `GET /api/safety` and `PUT /api/safety` with body
`{ "safeSearchEnabled": true }` (default `false`). Explicit rewrites take
precedence over Safe Search. When enabled, supported names answer with a CNAME
to the safe target plus the resolved target `A`/`AAAA` records (TTL 60 on the
CNAME; question remains the original name, authoritative `NOERROR`):

| Service | Matched names | Safe target |
|---------|---------------|-------------|
| Google | `google.<tld>`, `www.google.<tld>` (one or two TLD labels, e.g. `com`, `co.uk`) | `forcesafesearch.google.com` |
| Bing | `bing.com`, `www.bing.com` | `strict.bing.com` |
| DuckDuckGo | `duckduckgo.com`, `www.duckduckgo.com` | `safe.duckduckgo.com` |
| Yandex | `yandex.<tld>`, `www.yandex.<tld>` (regional domains, e.g. `ru`, `com.tr`) | `family.yandex.com.tr` |
| YouTube | `youtube.com`, `www.youtube.com`, `m.youtube.com`, `music.youtube.com`, `youtubekids.com`, `youtube-nocookie.com`, `youtu.be`, `youtubei.googleapis.com`, `youtube.googleapis.com` (and `www.` variants) | `restrict.youtube.com` |
| Ecosia | `ecosia.org`, `www.ecosia.org` | `safe.ecosia.org` |
| Pixabay | `pixabay.com`, `www.pixabay.com` | `safe.pixabay.com` |

## Backup and restore

`GET /api/backup` returns a versioned JSON document:

```json
{ "format": "ferrous-backup", "version": 1, "createdUnix": 1797350000,
  "data": { "lists": [], "clients": [], "guardian": {}, "services": [],
            "rules": [], "blocking": {}, "rewrites": [], "safety": {},
            "dns": {}, "dhcp": {}, "queryLog": {}, "devices": [] } }
```

It contains configuration only: lists (URL, format, interval, enabled,
category, action), clients (name, IP, enabled, list assignments, quotas,
services override), Guardian alert categories, global blocked services with
schedules, custom/allow rules, blocking mode, rewrites, Safe Search, full DNS
settings, DHCP settings + static leases, query-log retention/anonymizer and
device label/type overrides. It never contains admin users/password hashes or
sessions, the API token, WireGuard settings/peers/private keys, the alert
webhook URL, query-log rows, dynamic DHCP leases, cached list snapshots or
pause/time-request state.

`POST /api/backup/restore` accepts the same document, rejects unsupported
format/version, unknown or malformed entries, duplicate list/client/rule/
rewrite/static-lease conflicts and invalid DNS/DHCP/service values before
writing anything, then applies all changes in one SQLite transaction. Restore
replaces the managed sections above (list rows are reset and reloaded in the
background; client/household pause state and time requests are cleared) while
leaving users, tokens, WireGuard and the alert webhook untouched. It returns
`{ "restored": { ...counts... }, "restartRequired": false }`; runtime state is
resynced live, and `restartRequired` is only true if a post-commit runtime
apply failed (the database restore still succeeded). The **Backup** tab
downloads a dated JSON file, previews an uploaded backup and requires
confirmation before restoring.

## Check

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo bench -p ferrous-blocklist --bench trie -- --quick
cargo bench --bench forward -- --quick
cargo test -p ferrous-core --test real_lists -- --ignored --nocapture   # network
```

The criterion benchmarks measure the trie and the forwarding path against
themselves, for regression tracking. Competitor comparison is `bench/load.sh`.
Measured resource use (dev machine + blank target tables) is in
[docs/RESOURCES.md](docs/RESOURCES.md).

### UI smoke test

`ui/qa/smoke.mjs` starts a throwaway Ferrous instance (fresh temp dir, free
loopback ports, loopback open mode, update checks stubbed) and drives the built
UI in headless Chromium with Playwright. It checks the sidebar and page hubs,
query-log quick block dialog, mobile horizontal overflow (390×844), and fails on
any console error/warning, page error or failed request.

```sh
(cd ui && npm ci && npm run build && npx playwright install chromium)
cargo build -p ferrous --bin ferrous
node ui/qa/smoke.mjs    # or: cd ui && npm run smoke
```

The script uses `target/debug/ferrous` and `ui/dist` by default; override with
`FERROUS_BIN=/path/to/ferrous`, point at an existing Chrome with `CHROME_PATH`,
or run headed with `--headed` / `SMOKE_HEADED=1`.

GitHub Actions (`.github/workflows/ci.yml`) runs on pushes to `main` and pull
requests: Rust formatting, Clippy and workspace tests; a UI build that must
match the committed `ui/dist`; and the browser smoke test against a freshly
built debug binary.

## Migrate from Pi-hole or AdGuard Home

Imports write into the same SQLite state database the API manages, so imported
data shows up in the UI immediately:

```sh
ferrous import --pihole /etc/pihole/gravity.db --state-db /var/lib/ferrous/state.db
ferrous import --adguard /opt/AdGuardHome/AdGuardHome.yaml --state-db /var/lib/ferrous/state.db
ferrous import --adlists /etc/pihole/adlists.list --state-db /var/lib/ferrous/state.db
```

Sources can be combined in one command. Re-running is safe: duplicate lists,
clients, global services, rules, rewrites and static leases are counted as
skipped. Existing rows that are not in the imported file are left untouched
(imports merge; they never replace the current state), and settings are merged
field-wise with the currently saved values/defaults. Imported clients get an
empty list set, which means all enabled lists. Constructs Ferrous cannot
represent are reported as warnings instead of being dropped silently.

### What AdGuardHome.yaml imports

- **Filters**: `filters` entries (`url`, `enabled`) become block lists; disabled
  filters stay disabled. `whitelist_filters` are not imported (warning).
- **Clients**: `clients.persistent` (and the legacy top-level client list).
  Only the first plain IP identifier is used per client; `filtering_enabled:
  false` marks the client disabled. Client `blocked_services` (`ids` list or an
  array of ids/objects) becomes a per-client service override; unknown service
  ids are warned and skipped, and `use_global_blocked_services: false` with no
  ids creates an empty override. Extra IP identifiers, CIDR/MAC/ClientID
  identifiers, tags, per-client upstreams, parental/safebrowsing settings,
  per-client safe search, `use_global_settings: false`,
  `ignore_querylog`/`ignore_statistics` and blocked-service schedules are warned
  (schedules are applied always-on).
- **Global blocked services**: `filtering.blocked_services` accepts a string,
  list of strings/objects or `{ids, schedule}`; valid catalog ids are added
  without removing existing blocks. Unknown ids and schedules are warned
  (schedules are applied always-on).
- **Rewrites**: top-level `rewrites` and `filtering.rewrites` (`domain`,
  `answer`), with A/AAAA/CNAME inferred from the answer and wildcard domains
  (`*.example`) supported. Invalid entries are warned and skipped; duplicate
  `(domain, kind)` pairs are counted as skipped.
- **Custom rules**: `user_rules` (and `filtering.user_rules`) are validated as
  Ferrous rules and inserted enabled. Supported modifiers are `$important`,
  `$badfilter`, `$dnstype`, `$client` and `$denyallow`; unsupported modifiers or
  invalid rules are warned and skipped (`!` comments are ignored).
- **Safe Search**: `filtering.safe_search.enabled` (legacy
  `safesearch_enabled`) maps to the global Safe Search switch. Per-engine
  toggles are not imported; a warning is emitted when partial engines are
  disabled while Safe Search is enabled.
- **Blocking mode**: `filtering.blocking_mode` maps `default`/`null_ip`,
  `refused`, `nxdomain` and `custom_ip` (with `blocking_ipv4` and
  `blocking_ipv6`). Unknown modes or incomplete custom addresses are warned and
  skipped.
- **DNS settings**: `upstream_dns` and `fallback_dns` (bare IPs get `:53`;
  `udp://`, `tls://ADDR:PORT#SNI` and `https://` upstreams are accepted;
  `quic://`/DoQ, `sdns://`, per-domain `[/domain/]` entries and hostname-only
  DoT are warned/skipped), `upstream_mode` (`parallel` -> parallel;
  empty/`sequential` -> sequential; `load_balance`/`fastest_addr`/unknown ->
  sequential with warning), `cache_size` (0 disables; values above 1,000,000
  are warned and ignored), `cache_ttl_min`/`cache_ttl_max` (seconds, max 7
  days), `enable_dns_rebinding_protection` + `allowed_hostnames` (or
  `allowed_domains`), `allowed_clients`, `disallowed_clients`,
  `disallowed_domains`, and `ratelimit` (0 disables; otherwise requests/second
  with the default burst of 200). The DNS settings row is written only when at
  least one supported field validates and the merged upstream list is non-empty.
  Listener fields (`bind_hosts`, `port`, `https`, `tls`), `enable_dnssec`,
  `cache_optimistic`, `bootstrap_dns`, `edns_client_subnet`,
  `ratelimit_subnet_len_ipv4/6`, `ratelimit_whitelist` and HTTP/3 flags are
  warned and not imported.
- **DHCP**: `dhcp.enabled` plus `dhcpv4` (or legacy `ipv4_conf`: `gateway_ip`,
  `subnet_mask`, `range_start`, `range_end`, `lease_duration`) and
  `v4_dns_servers`/`dns_servers` are validated with the DHCP settings rules and
  saved only when valid; an invalid configuration is warned and skipped without
  failing the import. `static_leases` (`mac`, `ip`, `hostname`) are validated
  and inserted; invalid or conflicting reservations are warned/skipped. Dynamic
  leases, DHCPv6, `interface_name`, a custom `local_domain_name` and
  `dhcpv4.options` are not imported (warned when configured).
- **Query log**: `querylog.interval` (Go duration such as `168h0m0s` or
  `2160h`) is rounded to days and clamped to 1..=365 (warning when clamped or
  unparseable), and `anonymize_client_ip` sets client anonymization.
  `querylog.dir_path` and `enabled: false` are warned/not represented; query-log
  files and history are not imported.
- **Never imported**: `users` (web passwords/bcrypt hashes), TLS certificate and
  private-key material, `whitelist_filters`, HTTP UI settings and unknown
  sections. Warnings are generic and never print secret values.

Module errors, malformed YAML, oversized files (>16 MiB) and unsupported field
shapes are reported as warnings or typed errors; hostile values cannot abort
the whole import unless the YAML itself is unparseable.

## Deploy

- **Install script** (Linux, x86-64 or ARM): installs the static binary, the
  admin UI, a starter config and a hardened systemd unit.

  ```sh
  curl -fsSL https://raw.githubusercontent.com/bitsoven/ferrous/main/install.sh | sudo sh
  ```

  Prefer downloading the versioned `install.sh` (or the tarball) from
  [releases](https://github.com/bitsoven/ferrous/releases) and inspecting it
  before running it with sudo; piping the moving `main` branch to a root shell is
  only a convenience. Pass flags through `sh -s --` when piping (for example
  `... | sudo sh -s -- --version v0.1.0`). Releases publish `SHA256SUMS`
  (SHA-256 integrity only; they are not signed yet).

  Root installs keep the config `0640 root:ferrous`, the state directory
  `0700 ferrous:ferrous` and UI files readable by the service; non-root installs
  use `0600` for the config and `0700` for the state directory. The systemd unit
  sets `UMask=0077` and `StateDirectoryMode=0700`. After creating the first admin
  user on a running service, restart it (`sudo systemctl restart ferrous`) so
  the API stops serving in open mode and requires login.
- **Updating**: the installer also installs `ferrous-update`, which asks GitHub
  for the latest release and, if it is newer than the installed binary,
  downloads that release, verifies `SHA256SUMS`, stages the new binary, UI,
  updater and unit on the same filesystem, swaps them in via rename, restarts
  the service, verifies the installed version and rolls back if any step fails
  (config and state are untouched).

  ```sh
  ferrous-update --check     # installed vs latest, changes nothing
  sudo ferrous-update        # update when a newer release exists
  ```

  On an install that predates `ferrous-update`, prefer downloading `update.sh`
  from the matching release tag (or the tarball) over piping
  `https://raw.githubusercontent.com/bitsoven/ferrous/main/update.sh` to sudo.
  The UI checks GitHub on load too: a newer release shows an "Update available"
  banner in the sidebar, and the Dashboard card's **Check for updates** button
  re-checks on demand.
- **Docker**: `docker compose up -d` with `docker-compose.yml`; mount your config
  and data, and note that port 53 may be taken by `systemd-resolved`. The admin
  UI is published on host loopback (`127.0.0.1:5301:5301`) by default; expose it
  to the LAN only behind an HTTPS reverse proxy (with `api_cookie_secure = true`)
  or on a trusted network with login/token enforcement. DHCP is optional;
  publish `67:67/udp` when it is enabled in the UI (drop the mapping otherwise).
- **systemd**: `packaging/ferrous.service` (hardened unit with `UMask=0077`,
  `StateDirectory=ferrous`, `StateDirectoryMode=0700`, `ProtectClock=yes`,
  `RestrictSUIDSGID=yes`, and only `CAP_NET_BIND_SERVICE`). Keep the admin UI on
  loopback or behind an HTTPS reverse proxy; set `api_cookie_secure = true`
  behind HTTPS.
- **Release builds**: `scripts/release.sh` builds static musl binaries for
  `x86_64`, `aarch64` (Pi 3/4/5, Zero 2 W 64-bit), `armv7` and `armv6` (Pi Zero /
  Zero W, Pi 1); CI runs the same
  targets on tag pushes (`.github/workflows/release.yml`). The dev Mac has no
  musl toolchain, so those artifacts are produced by CI or a Linux host.
- Details and install steps: [packaging/README.md](packaging/README.md).

## Deliberately absent

Upstream DoQ, DHCPv6, DNSSEC validation, built-in ACME/Let's Encrypt
certificate issuance, WireGuard full-tunnel (exit-node) mode, and
multi-identifier client rules (clients are keyed by a single IP; MAC/CIDR
identifiers are not implemented). Each is left out rather than stubbed
(RULES §6).

## License

Ferrous is licensed under the **GNU General Public License v3.0 only**
(`GPL-3.0-only`); see [LICENSE](LICENSE). GPL-2.0-only was not an option here
because several dependencies (tokio, axum, reqwest) are Apache-2.0, which is
incompatible with GPLv2. Dependencies keep their own licenses.
