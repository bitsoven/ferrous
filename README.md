# Ferrous

A self-hosted DNS filter in Rust, aiming to be lighter and faster than Pi-hole
and AdGuard Home while reusing their blocklists and adding household-safety
features neither has. The reasoning and full phase plan are in
[PLAN.md](PLAN.md); the rules binding every change are in [RULES.md](RULES.md).

## Status: Phase 0

Forwarding works end to end: UDP and TCP listeners, plain-DNS upstreams, TCP
retry on truncation. **No filtering yet** — that is Phase 1 and it does not
land before Phase 0's benchmark is settled.

The Phase 0 exit criterion is *not* met yet. It requires numbers measured
against Pi-hole FTL and AdGuard Home on the same Raspberry Pi Zero 2 W, and
this code has only been run on macOS. The tooling to do it is in `bench/`;
`bench/README.md` states the method, and no number in this repository may be
filled in from estimate.

## Layout

```
crates/core   DNS engine: config, upstream exchange, serving
crates/cli    the `ferrous` binary
bench/        comparison benchmark scripts and method
```

## Run

```sh
cp ferrous.example.toml ferrous.toml   # edit listen/upstream
cargo run --release -- --config ferrous.toml
dig @127.0.0.1 -p 5300 example.com A
```

Port 53 needs root or `CAP_NET_BIND_SERVICE`. The example uses 5300 because
macOS mDNS already owns 5353.

## Check

```sh
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo bench --bench forward -- --quick
```

The criterion benchmark measures the forwarding path against itself, for
regression tracking. Competitor comparison is `bench/load.sh`, not this.

## Deliberately absent

`blocklist` and `api` crates, caching, DoH/DoT, DHCP, the web UI, and every
Guardian Mode hook. Each arrives with its own phase (RULES §6).
