# Ferrous — Resource Usage

Phase 6 asks for idle and loaded numbers on each target ("lightest" needs
numbers). **No target numbers exist yet**: target cells are blank on purpose.
The only measurements are from the dev laptop, labelled as such; never copy them
into a target row.

## Measured here (dev machine, not a target)

Machine: **Apple M1 Max, 10 cores, 32 GB RAM, macOS 27.2.1 (26B131), `Darwin 27.2.0 arm64`** — not a Pi, Linux or musl.

| Field | Value |
|---|---|
| Date (UTC) / commit | 2026-12-14 / `52b05cff41d047e002f1db0ce850062af73766bd` |
| Toolchain / build | rustc 1.90.0, cargo 1.90.0; `cargo build --release`, default features |
| Binary | `target/release/ferrous`, Mach-O 64-bit arm64, dynamically linked (`libSystem`, `CoreFoundation`, `Security`, `libiconv`) |
| Binary size (`bench/size.sh`) | 17,672,352 bytes (16.85 MB) |
| Upstream / cache | `1.1.1.1:53` (plain UDP) / default `cache_capacity = 10000` |
| API, query log, DoT, DoH, WireGuard | off (not configured) |

| Config | Idle RSS mean / peak | Loaded RSS mean / peak | Load during loaded sample |
|---|---|---|---|
| No lists: `listen = ["127.0.0.1:5399"]`, `upstream = ["1.1.1.1:53"]` | 11.36 / 11.36 MB | 12.50 / 12.59 MB | `dig` loop, 255 queries in 10 s (~25 qps) |
| Same + `default_lists = true` (3 lists) | 101.05 / 101.05 MB | 96.60 / 96.75 MB | `dig` loop, 305 queries in 10 s (~30 qps) |

- Idle, no lists: 10 samples x 0.5 s after a 2 s start-up wait; 11,632 KB mean
  and peak. A second fresh process before its load run read 11.30 MB.
- Idle, default lists: 10 samples x 0.5 s, ~30 s after start (fetch succeeded;
  log: StevenBlack 90,754, AdGuard 205,591 (+196 allowed), OISD 64,937
  entries). 103,472 KB mean and peak.
- Loaded runs: fresh process, discarded 5 s `dig` warm-up loop, then a 10 s
  measured loop; `memory.sh` took 9 samples at 1 s starting 1 s after load.
  The lists-loaded sample (96.60 / 96.75 MB) is lower than lists-idle
  (101.05 MB) on a separate process; macOS `ps -o rss=` varies ~5% run to run,
  so this is noise, not memory falling under load.
- The `dig` loop is a closed-loop, one-query-at-a-time shell loop over
  `bench/queries.txt` (cache warm after the warm-up). Its rate (~25-30 qps) is
  limited by `dig` process start-up, not by Ferrous. `dnsperf` is not installed
  on this machine, so `bench/load.sh` was not run: no open-loop qps, loss or
  p50/p95/p99 was measured here.

Commands actually run (`$W` is a temp dir outside the repo; config is the pair
shown above, plus `default_lists = true` for the second pass):

```sh
cargo build --release
./bench/size.sh target/release/ferrous
./target/release/ferrous --config "$W/none.toml" & PID=$!
sleep 2
./bench/memory.sh --pid "$PID" --samples 10 --interval 0.5   # idle, no lists
# lists variant: wait ~30 s for fetch, then the same memory.sh command
# 10 s dig loop (elapsed 10 s, count written to file):
start=$SECONDS; n=0
while (( SECONDS - start < 10 )); do
  while IFS= read -r q; do
    dig @127.0.0.1 -p 5399 $q +tries=1 +time=2 +short >/dev/null 2>&1
    n=$((n + 1)); (( SECONDS - start >= 10 )) && break
  done < bench/queries.txt
done; echo "$n $((SECONDS - start))"
```

## Target hardware (blank until measured on that hardware)

One pass per list setting (no lists, then `default_lists = true`); never mix configs, cache settings or load modes in one row.

| Target (musl) | Idle RSS (MB) | Loaded RSS (MB) | QPS at fixed RATE | p50 / p95 / p99 (ms) | Binary size | Static / dynamic | OS image | Date | Commit |
|---|---|---|---|---|---|---|---|---|---|
| Pi Zero 2 W (aarch64) | | | | | | | | | |
| Pi 3/4/5 (aarch64) | | | | | | | | | |
| x86_64 | | | | | | | | | |

### Filling a column (on the target, from the repo root)

Fix the CPU governor first (`bench/README.md`, "Pi Zero 2 W setup").

```sh
TRIPLE=aarch64-unknown-linux-musl        # Pi Zero 2 W, Pi 3/4/5; or x86_64-unknown-linux-musl
cargo build --release --target "$TRIPLE"
BIN="target/$TRIPLE/release/ferrous"
./bench/size.sh "$BIN"                                   # binary size
file "$BIN"; ldd "$BIN" 2>&1 | head -n 1                 # static / dynamic
uname -srm; . /etc/os-release && echo "$PRETTY_NAME"     # OS image
date -u +%F; git rev-parse HEAD                          # date, commit

cat > /tmp/ferrous-res.toml <<'EOF'
listen = ["127.0.0.1:5353"]
upstream = ["9.9.9.9:53"]
# default_lists = true
EOF
"$BIN" --config /tmp/ferrous-res.toml & PID=$!
until dig @127.0.0.1 -p 5353 example.com A +time=1 +tries=1 >/dev/null 2>&1; do sleep 1; done

sleep 30
./bench/memory.sh --pid "$PID" --samples 15 --interval 1          # idle RSS, fresh process

./bench/load.sh --target 127.0.0.1:5353 --queries bench/queries.txt \
  --rate "$RATE" --concurrency 100 --duration 30 >/dev/null       # warm-up, discarded

./bench/load.sh --target 127.0.0.1:5353 --queries bench/queries.txt \
  --rate "$RATE" --concurrency 100 --duration 60 >/tmp/load.txt &
LPID=$!; sleep 1
./bench/memory.sh --pid "$PID" --samples 58 --interval 1          # loaded RSS
wait "$LPID"; cat /tmp/load.txt
```

`bench/load.sh` flags: `--target` resolver host/port; `--queries` query file
(`-d bench/queries.txt`); `--concurrency` max in flight (`-q`, 100);
`--duration` seconds (`-l`); `--rate` open-loop fixed offered rate (`-Q`).
Omit `--rate` only for the closed-loop pilot that picks `RATE` (half the lowest
median saturation rate). From the load summary record `throughput_qps` (at the
offered rate), `latency_p50_ms`, `latency_p95_ms`, `latency_p99_ms`, and check
`queries_lost` is 0. Write RSS as `rss_mean_mb / rss_peak_mb`. Run 3 (5 better)
fresh-process runs after reboot, report the median and keep raw outputs.

## Method notes

- **RSS source.** On Linux `bench/memory.sh` samples `VmRSS` from
  `/proc/PID/status`; peak is `VmHWM`, the lifetime high-water mark. On macOS
  there is no `VmHWM`: it uses `ps -o rss=` with peak = largest sample.
  1 MB = 1024 KB.
- **Idle before load.** Sample idle on a fresh process before any query load;
  `VmHWM` never decreases, so idle measured after load is invalid.
- **Warm-up discarded.** The 30 s `load.sh` run warms allocator, cache and
  upstream state and is never recorded; cold-start numbers need their own label.
- **Governor and thermals.** Set every core to `performance` before each run
  (reapply after every reboot), check `vcgencmd get_throttled` is `0x0` and
  record temperature. A throttled run is discarded and repeated.
- **Comparability.** Numbers are comparable only on identical hardware, OS
  image, commit, config, upstream, `bench/queries.txt`, list set, cache setting
  and offered rate. Record all of them with the row.
- **Cache.** `cache_capacity` defaults to 10000 entries; `0` disables it. State
  the value per row and never compare cached against uncached or cold against
  warm. The dev numbers above use the default cache.
- **Lists.** "No lists" and `default_lists = true` (StevenBlack unified hosts,
  AdGuard DNS filter, OISD small) are different configurations and get separate
  rows. With lists, wait until fetching and parsing finish before sampling idle.
- **Optional features.** DoT/DoH listeners, embedded WireGuard, the SQLite
  query log and the admin API add threads, buffers and crypto state. Rows with
  them enabled need their own labels; the dev numbers above have them all off.
- **Load mode.** Open-loop fixed rate is the comparison number; closed-loop
  saturation is a ceiling dependent on concurrency and generator. The `dig` loop
  above is neither a benchmark substitute nor a source of percentiles.
