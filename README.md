# Ferrous

A self-hosted DNS filter in Rust, aiming to be lighter and faster than Pi-hole
and AdGuard Home while reusing their blocklists and adding household-safety
features neither has. The reasoning and full phase plan are in
[PLAN.md](PLAN.md); the rules binding every change are in [RULES.md](RULES.md).

## Status

**Phase 0 (forwarding)** — done in code: UDP and TCP serving, plain-DNS
upstreams with TCP retry on truncation. The competitor benchmark on a Pi Zero
2 W is still owed; see `bench/`.

**Phase 1 (blocking engine)** — implemented:
- parsers for hosts-file, Adblock-Plus syntax and plain domain lists on one
  shared line reader; one internal representation (exact domain, `*` wildcard,
  regex)
- custom domain-suffix trie for exact/subdomain matching, criterion-benchmarked
- allowlist (exact + `*` wildcard + `@@` list exceptions) overriding blocks
- subscriptions with per-list refresh interval, local-file sources, and
  Pi-hole `adlists.list` import
- default bundle: StevenBlack unified hosts + AdGuard DNS filter + OISD small

The Phase 1 exit criterion — classification matching Pi-hole for the same lists
on a 500-ad / 500-clean set — has a committed harness
(`crates/core/tests/real_lists.rs`, ignored by default because it downloads the
live lists). The Pi-hole side of that comparison has not been run yet. No
benchmark number in this repository is estimated.

**Phase 2 (serving parity)** — partly implemented:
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

The Phase 2 exit criterion — a week as the household's DNS server with zero
noticed regressions — has not been attempted.

## Layout

```
crates/core        DNS engine: config, upstream exchange, serving, list refresh
crates/blocklist   format parsers, domain-suffix trie, matcher
crates/cli         the `ferrous` binary
bench/             comparison benchmark scripts and method
```

## Run

```sh
cp ferrous.example.toml ferrous.toml   # edit listen/upstream/lists
cargo run --release -- --config ferrous.toml
dig @127.0.0.1 -p 5300 example.com A
```

With `default_lists = true` the three default lists are downloaded at startup
(failure to fetch one is logged and the rest still load; a failed refresh keeps
the previous rules). Port 53 needs root or `CAP_NET_BIND_SERVICE`. The example
uses 5300 because macOS mDNS already owns 5353.

The query log is off until `query_log = "/path/queries.db"` is set; inspect it
with `sqlite3 queries.db 'select ts,name,blocked from queries order by id desc
limit 20'`. Blocked queries are logged with `blocked = 1`.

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

## Deliberately absent

The `api` crate, upstream DoH/DoT/DoQ forwarding, DHCP, the web UI, and every
Guardian Mode hook. Each arrives with its own phase (RULES §6).
