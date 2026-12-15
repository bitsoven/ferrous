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

**Resolver**
- response cache with correct TTL decrement/expiry, LRU-bounded, `cache_capacity`
  (default 10,000; `0` disables). Block decisions run before the cache.
- SQLite query log with bounded retention (1–365 days, default 7), batched writes
  off the query path, drop-and-count under overload, graceful drain on shutdown.
- DNS-over-TLS and DNS-over-HTTPS serving from one PEM certificate/key, with
  hickory setting ALPN (`dot` / `h2`) and matching the exact DoH path.
- encrypted upstreams: an ordered list mixing plain UDP, DoT
  (`tls://ADDR#SERVER_NAME`) and DoH (`https://…/dns-query`), with optional
  extra CA roots. DoT opens a fresh TLS connection per query (documented
  shortcut); reuse is not implemented yet.
- not implemented: DoQ upstream (no stable hickory 0.26 client; unverifiable
  here) and the optional DHCP server (no consumer of client identity until
  per-client config).

**Admin API and UI**
- axum REST API (`crates/api`): status, list CRUD + refresh, client CRUD with
  per-client list assignment, query-log pages, stats. Bearer-token auth
  (mandatory when bound off loopback), JSON errors, exact-path UI serving.
- Svelte 5 SPA (`ui/`): dashboard, lists, clients, devices, blocked services,
  WireGuard, Guardian, query log, stats; served from `ui/dist` by the API at `/`.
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
  labels and type overrides persist in the state DB. No active scanning and no
  PTR lookups; on non-Linux hosts only the non-neighbor sources contribute.
  If the netlink socket is unavailable (for example a sandbox without
  `AF_NETLINK`), discovery falls back to `/proc/net/arp` (IPv4 only) and logs
  once; the shipped systemd unit allows `AF_NETLINK`.

**Guardian Mode**
- lists carry a `category` and an `action`: `block` lists block matches, `track`
  lists only classify traffic so quotas can meter it.
- per-client, per-category quotas in minutes/day with weekday masks; usage is
  clustered from query-log timestamps at query time (no desyncing timer),
  resets at local midnight, and approved time requests raise the day's budget.
- one-tap pause per client and household-wide, applied before lists and even
  allowlists.
- repeated attempts in `alert_categories` send a JSON webhook
  (`blocked_attempt`), with threshold, window and cooldown; time requests also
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
setting changes; shortened retention removes older rows on the next write. With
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
appear. To surface hostnames, MACs and lease expiry from DHCP, point
`dhcp_lease_files` at your dnsmasq/ISC/Kea lease file (when unset, the common
paths `/var/lib/misc/dnsmasq.leases`, `/var/lib/dhcp/dhcpd.leases` and
`/var/lib/kea/kea-leases4.csv` are tried if present). Devices routed through
another router or isolated by guest Wi-Fi show only the IP Ferrous sees.

DoT/DoH are off until their listeners and a certificate are configured. For a
local test certificate:

```sh
cargo run -p ferrous-core --example gen-cert -- /tmp/ferrous-certs
# then set tls_listen / doh_listen / tls_cert / tls_key in ferrous.toml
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
warning. `api_token` remains supported as a bearer token for scripts and
automation; the UI uses the session cookie and never stores the token.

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
Attempt alerts and time-request notifications are POSTed as JSON to
`alert_webhook` when configured.

For devices that leave the network, open the **WireGuard** tab: set the listen
address (`0.0.0.0:51820`) and a virtual DNS IP (`10.64.0.1`), enable it, then add
a peer. The tab returns the phone's `[Interface]`/`[Peer]` profile; give the peer
a `tunnel_ip` that matches a Client entry so per-device rules apply. The
phone's WireGuard config uses `Endpoint = <host>:51820`, the peer key pair, and
`AllowedIPs = 10.64.0.1/32` — only DNS is tunnelled. Quotas, pauses and lists
then apply through the tunnel exactly as on the LAN. This is DNS-only mode; a
full exit node (all traffic) is not implemented.

## Check

```sh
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

## Migrate from Pi-hole or AdGuard Home

Imports write into the same SQLite state database the API manages, so lists and
clients show up in the UI immediately:

```sh
ferrous import --pihole /etc/pihole/gravity.db --state-db /var/lib/ferrous/state.db
ferrous import --adguard /opt/AdGuardHome/AdGuardHome.yaml --state-db /var/lib/ferrous/state.db
ferrous import --adlists /etc/pihole/adlists.list --state-db /var/lib/ferrous/state.db
```

Sources can be combined in one command. Re-running is safe: duplicate URLs and
client IPs are counted as skipped. Imported clients get an empty list set, which
means all enabled lists. Constructs Ferrous cannot represent yet (per-domain
regex rules, groups, MAC-only client IDs, AdGuard `user_rules`) are reported as
warnings instead of being dropped silently.

## Deploy

- **Install script** (Linux, x86-64 or ARM): installs the static binary, the
  admin UI, a starter config and a hardened systemd unit.

  ```sh
  curl -fsSL https://raw.githubusercontent.com/bitsoven/ferrous/main/install.sh | sudo sh
  ```

  Pass flags through `sh -s --` (for example
  `... | sudo sh -s -- --version v0.1.0`), or download both the tarball and
  `install.sh` from [releases](https://github.com/bitsoven/ferrous/releases),
  which is the option to prefer for anything long-lived.
- **Updating**: the installer also installs `ferrous-update`, which asks GitHub
  for the latest release and, if it is newer than the installed binary,
  downloads that release, verifies `SHA256SUMS`, replaces the binary and UI and
  restarts the service (config and state are untouched).

  ```sh
  ferrous-update --check     # installed vs latest, changes nothing
  sudo ferrous-update        # update when a newer release exists
  ```

  On an install that predates `ferrous-update`, run the updater directly:
  `curl -fsSL https://raw.githubusercontent.com/bitsoven/ferrous/main/update.sh | sudo sh`.
  The UI checks GitHub on load too: a newer release shows an "Update available"
  banner in the sidebar, and the Dashboard card's **Check for updates** button
  re-checks on demand.
- **Docker**: `docker compose up -d` with `docker-compose.yml`; mount your config
  and data, and note that port 53 may be taken by `systemd-resolved`.
- **systemd**: `packaging/ferrous.service` (hardened unit, `CAP_NET_BIND_SERVICE`,
  `StateDirectory=ferrous`).
- **Release builds**: `scripts/release.sh` builds static musl binaries for
  `x86_64`, `aarch64` (Pi 3/4/5, Zero 2 W 64-bit), `armv7` and `armv6` (Pi Zero /
  Zero W, Pi 1); CI runs the same
  targets on tag pushes (`.github/workflows/release.yml`). The dev Mac has no
  musl toolchain, so those artifacts are produced by CI or a Linux host.
- Details and install steps: [packaging/README.md](packaging/README.md).

## Deliberately absent

Upstream DoQ, DHCP, and WireGuard full-tunnel (exit-node) mode. They are left
out deliberately (RULES §6).

## License

Ferrous is licensed under the **GNU General Public License v3.0 only**
(`GPL-3.0-only`); see [LICENSE](LICENSE). GPL-2.0-only was not an option here
because several dependencies (tokio, axum, reqwest) are Apache-2.0, which is
incompatible with GPLv2. Dependencies keep their own licenses.
