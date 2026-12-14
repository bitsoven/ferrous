# Ferrous Phase 0 Benchmark Method

This directory contains the tooling and the written method for testing the Phase 0
claim: a minimal forwarding-only Ferrous resolver should be faster and lighter than
Pi-hole FTL and AdGuard Home on the same hardware. The target hardware is a
**Raspberry Pi Zero 2 W** (aarch64, 4 cores, 512 MB RAM).

The scripts work on macOS first (the current development machine) and on Linux.
A three-way result table belongs on the Pi Zero 2 W, not on a laptop. See
[Running on macOS](#running-on-macos) for what can and cannot be done there.

> **No number in this file, or in any Ferrous write-up, may be filled in from
> memory, vendor marketing, another machine, or an estimate.** A results cell is
> valid only if it comes from a saved run on the hardware, OS and date written in
> that row. If it was not run, leave the cell blank and write "not measured".

## Files

| File | Purpose |
|---|---|
| `load.sh` | Runs UDP load with `dnsperf` and prints one summary block: completed qps, loss, and min/avg/p50/p95/p99/max latency in ms. Supports closed-loop saturation (no `--rate`) and fixed offered rate (`--rate`, open-loop). |
| `queries.txt` | Committed 500-line `dnsperf` query file. Deterministic output of `generate-queries.sh`. |
| `generate-queries.sh` | Regenerates or expands `queries.txt` (default 500 lines, up to 1920 unique lines without editing the embedded lists). |
| `memory.sh` | Samples one PID. On Linux reads `VmRSS` and `VmHWM` from `/proc/PID/status`; on macOS falls back to `ps -o rss=`. Prints mean and peak in KB and MB. |
| `size.sh` | Reports a binary's on-disk size in bytes with MB in parentheses. On Linux only, also runs `size(1)` if it is installed. |

Requirements: bash (macOS system bash 3.2 works), coreutils, `ps`, POSIX `awk`;
`load.sh` additionally needs `dnsperf`. No Python, jq, bc or Docker is required.

## What is being compared

The comparison is the **Phase 0 resolver hot path**: UDP IPv4, plain DNS, one
upstream, caching on, no filtering. Ferrous does not have blocklists in Phase 0,
so Pi-hole and AdGuard Home run with filtering disabled. A forwarding-only Ferrous
must never be compared against a competitor that is filtering.

Every candidate must run with:

- **The same single upstream resolver, for all three, for every run.** Only one
  upstream entry; no secondary, fallback or bootstrap resolver that could take
  over. The commands below use `UPSTREAM=9.9.9.9` as an example: choose one nearby
  recursive resolver and keep it fixed for the whole comparison. Record it.
- **No blocklists** (Phase 0 baseline). Set Pi-hole `dns.blocking.active=false` and
  AdGuard Home `filtering.protection_enabled=false` and
  `filtering.filtering_enabled=false`. If a later test adds filtering, every
  candidate must load the exact same list content and finish list loading before
  measurement. Do not mix a no-filter row and a filtered row in one table.
- **The same cache setting for all three.** Ferrous has a response cache in
  Phase 2 (`cache_capacity`, default 10,000 entries; `0` disables it). Disable it
  on all three for the plain-forwarding baseline, or enable it on all three and
  state the sizes in the results table. Never compare a cached candidate against
  an uncached one, and never mix cached and uncached rows in one table.
- **No rate limiting** for any candidate. Pi-hole FTL defaults to 1000 queries per
  60 seconds per client and AdGuard Home defaults to 20 qps; leaving either on
  measures the rate limiter, not DNS resolution. Disable both explicitly below.
- **DNSSEC off, plain UDP only, no DoH/DoT, no query logging to disk** on
  competitors where configurable. Ferrous Phase 0 has no query log. Leave all other
  settings at shipped defaults and record the versions.
- **The same port and load generator**: `dnsperf` and `bench/queries.txt` are used
  against `127.0.0.1:5353` on the Pi for all three. Running the generator on the Pi
  shares its 4 cores with the server under test; that is the same handicap for every
  candidate. Label results as co-located. Do not switch to a laptop-generated load
  halfway through the comparison.

## Pi Zero 2 W setup (the only hardware used for reported numbers)

Use a **64-bit Raspberry Pi OS Lite** image (aarch64). Boot it, get SSH access, and
do not install a desktop. A Pi Zero 2 W has no Ethernet port; unless a USB OTG
Ethernet adapter is used, upstream DNS traffic leaves over Wi-Fi. The load
generator talks to loopback, so Wi-Fi is only used for upstream misses and SSH.
Keep the network path identical for all candidates and record it.

Install the tools:

```sh
sudo apt-get update
sudo apt-get install -y dnsperf dnsutils
dnsperf -h >/dev/null 2>&1
```

`dnsperf -h` should exit 0. `dig` (from `dnsutils`) is used only for readiness and
sanity checks. If `dnsperf` is missing, `bench/load.sh` also prints install commands
for Homebrew, Debian/Ubuntu/Pi OS, Fedora and Arch.

Fix the CPU governor to `performance` before every candidate and **after every
reboot** (the setting does not survive a reboot):

```sh
cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_available_governors
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor >/dev/null
cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
```

Every line of the last output must read `performance`. If `performance` is not
listed as available, stop and record the available governors instead of silently
mixing governors. Check `vcgencmd get_throttled` (expect `throttled=0x0`) and
`vcgencmd measure_temp` before and after a run. A throttled or overheated Pi
invalidates the run.

Reduce background noise, and keep it identical for all candidates. Masking the
package-update units keeps them off across the reboots between runs:

```sh
sudo systemctl mask --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
```

After the benchmark session, undo that with
`sudo systemctl unmask unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer`.
Do not run `apt`, builds, downloads or other benchmarks during a measurement. Do not
use the Pi as the household's live DNS server while benchmarking; schedule downtime
or isolate it. Reboot between candidates' final runs and wait about a minute after
boot for services to settle, then reapply and verify the governor.

## Exact commands

Run everything from the repository root with the benchmark work directory outside
the repo:

```sh
cd "$HOME/Ferrous"                 # adjust if the repo is cloned elsewhere
RESULTS="$HOME/ferrous-bench/results"
mkdir -p "$RESULTS"
UPSTREAM=9.9.9.9                  # example only: one nearby resolver, never changed mid-comparison
TARGET=127.0.0.1:5353
CONCURRENCY=100
DURATION=60
```

`load.sh` uses `--concurrency` as `dnsperf -q` (maximum queries in flight) and
`--duration` as `dnsperf -l`. The default target is `127.0.0.1:5353` and the default
query file is `bench/queries.txt`.

### Ferrous (Phase 0 forwarding-only binary)

```sh
NAME=ferrous
BIN="$HOME/Ferrous/target/release/ferrous"
cat >"$RESULTS/ferrous.toml" <<EOF
listen = ["127.0.0.1:5353"]
upstream = ["$UPSTREAM:53"]
cache_capacity = 0          # uncached baseline; drop this line for cached runs
EOF
"$BIN" --config "$RESULTS/ferrous.toml" \
  >"$RESULTS/ferrous.log" 2>&1 &
PID=$!
until dig @127.0.0.1 -p 5353 example.com A +time=1 +tries=1 >/dev/null 2>&1; do sleep 1; done
ps -p "$PID" -o pid=,comm=
```

`ferrous.toml` above assumes `$UPSTREAM` is a bare IPv4 address; if you picked an
IPv6 resolver, write the bracketed address with port (`"[2620:fe::fe]:53"`). Record
the Ferrous git commit in the results. If `$PID` exits, read `ferrous.log` — a bind
or config error there is the cause.

The `until dig` readiness loop (and the identical loops below) should finish in a
few seconds; if it does not, the candidate failed to bind, so stop it (`Ctrl-C` the
loop) and read its log before continuing. Stop Ferrous with `kill "$PID"` (and
`wait "$PID" 2>/dev/null || true` if it is a child of the current shell).

### Pi-hole FTL (v6)

Install Pi-hole with the official installer and complete its prompts (any web
password/interface answers are fine; the benchmark settings are applied next):

```sh
curl -sSL https://install.pi-hole.net | sudo bash
[ -e /etc/pihole/pihole.toml.pre-bench ] || sudo cp /etc/pihole/pihole.toml /etc/pihole/pihole.toml.pre-bench
```

Apply the benchmark configuration, disable blocking, DNSSEC, query logging (both
the text log and the long-term query database) and rate limiting, then restart FTL:

```sh
sudo pihole-FTL --config dns.port 5353
sudo pihole-FTL --config dns.upstreams '[ "9.9.9.9" ]'   # same value as $UPSTREAM
sudo pihole-FTL --config dns.cache.size 0
sudo pihole-FTL --config dns.blocking.active false
sudo pihole-FTL --config dns.dnssec false
sudo pihole-FTL --config dns.queryLogging false
sudo pihole-FTL --config database.maxDBdays 0
sudo pihole-FTL --config dns.rateLimit.count 0
sudo pihole-FTL --config dns.rateLimit.interval 0
sudo systemctl restart pihole-FTL
```

If `$UPSTREAM` is not `9.9.9.9`, put your chosen address in the `dns.upstreams`
command instead. Start and identify the process:

```sh
NAME=pihole-ftl
BIN="$(command -v pihole-FTL)"
sudo systemctl restart pihole-FTL
until dig @127.0.0.1 -p 5353 example.com A +time=1 +tries=1 >/dev/null 2>&1; do sleep 1; done
PID="$(systemctl show -p MainPID --value pihole-FTL)"
ps -p "$PID" -o pid=,comm=
pihole -v
```

Stop FTL between candidates/runs with `sudo systemctl stop pihole-FTL`. Restore
`/etc/pihole/pihole.toml.pre-bench` if this Pi was already a live Pi-hole before
benchmarking. `memory.sh` reads `/proc/$PID/status`, which is normally world-readable;
if it is not on your system, run `memory.sh` with `sudo`.

### AdGuard Home

Install with the official script, which unpacks `/opt/AdGuardHome` and registers a
service:

```sh
curl -s -S -L https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh | sh -s -- -v
```

If this is a fresh AdGuard Home, finish its first-run setup wizard once at
`http://<pi-address>:3000` (set any admin credentials, listen on all interfaces or
localhost, and allow DNS on port 53 or 5353; it will be overwritten by the settings
below). The wizard creates `/opt/AdGuardHome/AdGuardHome.yaml`. Then stop the service
and back up/edit the YAML:

```sh
sudo /opt/AdGuardHome/AdGuardHome -s stop
[ -e /opt/AdGuardHome/AdGuardHome.yaml.pre-bench ] || sudo cp /opt/AdGuardHome/AdGuardHome.yaml /opt/AdGuardHome/AdGuardHome.yaml.pre-bench
sudoedit /opt/AdGuardHome/AdGuardHome.yaml
```

Merge these keys into the existing YAML (keep all other settings; do not replace the
whole file), using your chosen upstream in place of `9.9.9.9`:

```yaml
dns:
  bind_hosts:
    - 127.0.0.1
  port: 5353
  upstream_dns:
    - 9.9.9.9
  cache_enabled: false
  cache_optimistic: false
  enable_dnssec: false
  ratelimit: 0
  aaaa_disabled: false

filtering:
  protection_enabled: false
  filtering_enabled: false

querylog:
  enabled: false
  file_enabled: false

statistics:
  enabled: false
```

`dns.cache_enabled` requires a current AdGuard Home (v0.107.65 or newer); on an older
build caching cannot be disabled this way — record the version and note the mismatch
instead of comparing uncached Ferrous against a cached AdGuard Home.
Start and identify the process:

```sh
NAME=adguard-home
BIN=/opt/AdGuardHome/AdGuardHome
sudo /opt/AdGuardHome/AdGuardHome -s start
until dig @127.0.0.1 -p 5353 example.com A +time=1 +tries=1 >/dev/null 2>&1; do sleep 1; done
PID="$(pgrep -x AdGuardHome | head -n 1)"
ps -p "$PID" -o pid=,comm=
"$BIN" --version
```

Stop AdGuard Home with `sudo /opt/AdGuardHome/AdGuardHome -s stop`. Restore
`AdGuardHome.yaml.pre-bench` if the Pi was already using AdGuard Home.

## Measurement procedure

There are two stages. Stage 1 is a pilot that chooses the fixed offered rate used
for the honest, like-for-like load. Stage 2 produces every number that goes into
the results table. Do not fill any result cell from Stage 1.

### Stage 1: pilot closed-loop runs to choose `RATE`

The closed-loop saturation rate is measured for each candidate first, only to pick
an offered rate that all three can sustain. For each candidate (fresh process):

```sh
# After launching the candidate and warm-up readiness check above:
./bench/load.sh --target "$TARGET" --queries bench/queries.txt \
  --concurrency "$CONCURRENCY" --duration 30 >/dev/null        # warm-up, discarded

for RUN in 1 2 3; do
  ./bench/load.sh --target "$TARGET" --queries bench/queries.txt \
    --concurrency "$CONCURRENCY" --duration 60 \
    | tee "$RESULTS/pilot-${NAME}-closed-run${RUN}.txt"
done
```

Warm up and test each candidate as a fresh process (restart it between candidates).
Take the lowest median closed-loop qps among the three candidates and choose **one
fixed `RATE`** comfortably below it (for example half of that value, rounded down).
Export it for the rest of the session:

```sh
read -r -p "Chosen offered RATE (queries/sec, from Stage 1): " RATE
export RATE
```

Sanity-check `RATE` in Stage 2: every candidate must offer and complete about
`RATE` queries/sec with 0% loss. If any candidate cannot, lower `RATE` (or raise
`--concurrency` if the in-flight cap, not the server, was binding) and rerun Stage 2
for **all three** candidates at the new rate. Never compare candidates measured at
different rates.

### Stage 2: final runs

Do the following for each candidate, for `RUN=1`, `2`, `3` (five runs are better),
starting each run after a fresh reboot, governor check, and a fresh candidate
process. Use the same `RATE`, `CONCURRENCY=100` and `DURATION=60` for all three.

1. **Record the environment** (once per session, and again if anything changes):

   ```sh
   {
     echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
     echo "upstream=$UPSTREAM"
     echo "target=$TARGET"
     echo "rate=$RATE"
     echo "uname=$(uname -srm)"
     echo "os=$(. /etc/os-release && echo "$PRETTY_NAME")"
     echo "nproc=$(nproc)"
     echo "mem=$(free -m | awk '/^Mem:/ {print $2 " MB total"}')"
     echo "dnsperf=$(dpkg-query -W -f='${Version}' dnsperf)"
     echo "governors=$(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor | tr '\n' ' ')"
     echo "temp=$(vcgencmd measure_temp 2>/dev/null || true)"
     echo "throttled=$(vcgencmd get_throttled 2>/dev/null || true)"
     echo "queries_sha256=$(sha256sum bench/queries.txt | awk '{print $1}')"
   } | tee "$RESULTS/environment.txt"
   ```

2. **Start the candidate and set `NAME`, `BIN`, `PID`** using its section above.
   Confirm with `ps -p "$PID" -o pid=,comm=` and the readiness `dig`.

3. **Binary size** (once per candidate version is enough; output is independent of
   load):

   ```sh
   ./bench/size.sh "$BIN" | tee "$RESULTS/${NAME}-size.txt"
   ```

4. **Idle RSS**, on the fresh process before any load test. The single readiness
   `dig` above is the only query this process has answered so far. Wait 30 seconds
   after readiness for startup work to settle, then sample with no queries being sent:

   ```sh
   sleep 30
   ./bench/memory.sh --pid "$PID" --samples 15 --interval 1 \
     | tee "$RESULTS/${NAME}-idle-run${RUN}.txt"
   ```

   On Linux the peak is `VmHWM`, a lifetime high-water mark, so this must happen on
   the fresh process before warming or loading it.

5. **Warm-up, discarded.** This warms the process (allocator, code paths, OS and
   upstream state). Do not record it:

   ```sh
   ./bench/load.sh --target "$TARGET" --queries bench/queries.txt \
     --rate "$RATE" --concurrency "$CONCURRENCY" --duration 30 >/dev/null
   ```

6. **Measured open-loop run at fixed `RATE`, with loaded RSS.** Start the load in
   the background, let it get going for one second, then take one memory sample per
   second while the 60-second load is in progress:

   ```sh
   ./bench/load.sh --target "$TARGET" --queries bench/queries.txt \
     --rate "$RATE" --concurrency "$CONCURRENCY" --duration "$DURATION" \
     >"$RESULTS/${NAME}-open-run${RUN}.txt" 2>"$RESULTS/${NAME}-open-run${RUN}.err" &
   LOAD_PID=$!
   sleep 1
   ./bench/memory.sh --pid "$PID" --samples "$((DURATION - 2))" --interval 1 \
     | tee "$RESULTS/${NAME}-loaded-run${RUN}.txt"
   wait "$LOAD_PID"
   cat "$RESULTS/${NAME}-open-run${RUN}.txt"
   ```

   This run gives **completed qps at the fixed offered rate**, p50/p95/p99 (in ms)
   and loss, plus **RSS under load**. Check the summary before accepting it:
   `queries_lost` should be `0 (0.00%)`, and `queries_sent` should be close to
   `RATE * DURATION` (within roughly one second's worth of queries). If many queries
   were never sent, the in-flight cap (`--concurrency`) was too low; if queries were
   lost, the server could not sustain `RATE`. In either case do not use the run.

7. **Closed-loop saturation run**, same warm process:

   ```sh
   ./bench/load.sh --target "$TARGET" --queries bench/queries.txt \
     --concurrency "$CONCURRENCY" --duration "$DURATION" \
     | tee "$RESULTS/${NAME}-closed-run${RUN}.txt"
   ```

8. **Stop the candidate** using its stop command. Reboot before the next run, so
   temporary files, caches, thermal state and memory are not carried over.

After all runs, for each candidate/metric take the **median of the 3 (or 5) runs**
and record the minimum and maximum alongside it in your notes. If a run was
invalidated (loss, throttling, a background job, wrong governor), discard it, say
why, and repeat it for all candidates if conditions changed.

Driver sanity check: `dig @127.0.0.1 -p 5353 example.com A +time=2 +tries=1` should
return a real answer (not `SERVFAIL`/`REFUSED`) for every candidate before its run.
`dnsperf` counts any received response, including `SERVFAIL`, as completed; a broken
upstream would therefore look "fast" if you only read qps.

## What the numbers mean

Let `C` be the number of completed responses (any DNS RCODE, timeouts excluded) and
`T` be dnsperf's `Run time (s)` (wall clock from start to finish, including draining
outstanding replies).

**`queries/sec` = completed responses / `T`.** `bench/load.sh` prints this as
`throughput_qps`.

- **Closed-loop (no `--rate`)** means dnsperf never has more than `--concurrency`
  queries outstanding and sends the next query as soon as one completes. Offered
  load is whatever the server and generator can sustain. `C / T` is the maximum
  sustainable throughput under that client policy; by Little's law it is roughly
  `concurrency / mean latency` when the server is the bottleneck. It is a saturation
  ceiling, not the query rate of a real household, and it can be capped by the load
  generator rather than by the server.
- **Open-loop at fixed rate (`--rate R`, passed to `dnsperf -Q R`)** means dnsperf
  tries to offer `R` queries/sec regardless of how fast the server answers. `C / T`
  is then the *delivered* rate, which should be compared against the offered `R`.
  If the server keeps up, completed qps is about `R` and latency stays low. If it
  falls behind, outstanding requests accumulate (up to dnsperf's `-q` safety cap),
  latency rises, sending slows or answers time out (`queries_lost`), and all of that
  is visible in the same summary. A fixed offered rate is the honest comparison
  because every candidate faces the exact same workload: a slower candidate cannot
  hide by simply receiving less load, as it can in a closed-loop test. Report the
  offered rate, completed qps, loss and tail latency together. Strictly, `-Q` rate
  limits in one-second slices and `-q` still caps in-flight queries; if `-q` ever
  binds, the run is no longer a clean fixed-rate test, so keep it high enough and
  verify `queries_sent` is close to `R * duration`.

**Latency percentiles.** `bench/load.sh` runs `dnsperf -v`, keeps each completed
query's round-trip latency (seconds, microsecond resolution, as printed by dnsperf),
and computes nearest-rank percentiles: for `n` samples, pXX is the value at sorted
1-based rank `ceil(XX/100 * n)`. Results are printed in milliseconds as
`latency_p50_ms`, `latency_p95_ms`, `latency_p99_ms`, plus min/avg/max. The
percentiles cover completed queries only; lost queries are excluded from latency and
must be read from `queries_lost`. `dnsperf` itself does not print these percentiles;
`load.sh` computes them. Its verbose per-query output is streamed through `awk` and
only the latencies are kept in a temporary directory, which is removed on exit, so
no multi-hundred-megabyte log is left on the Pi's SD card.

**RSS.** `bench/memory.sh` prints `rss_mean_kb`/`rss_mean_mb` and
`rss_peak_kb`/`rss_peak_mb`. On Linux the mean is over sampled `VmRSS`; the peak is
`VmHWM`, the kernel's lifetime high-water mark since process start. That is why idle
must be sampled on a fresh process before load, and loaded RSS during the measured
load. On macOS there is no `VmHWM`, so the script uses `ps -o rss=` and defines the
peak as the largest sampled RSS. Here 1 KB = 1024 bytes and 1 MB = 1024 KB, matching
both `/proc` and `ps`.

**Binary size.** `bench/size.sh` reports on-disk file bytes and `bytes / 1048576` MB.
On Linux it also runs `size(1)` for the ELF text/data/bss breakdown if `size`
exists. That breakdown is not the on-disk file size and does not include shared
libraries used by dynamically linked binaries; use the byte count for the table.

## Results table template

Leave cells empty until a real run on the stated hardware has produced them. One
row per candidate; the hardware/OS/date column must be identical across a table.
Put the median of the 3 (or 5) runs in each cell, keep the min–max range and raw
files in the notes, and write each RSS cell as `mean / peak` MB (for example, take
both from the `memory.sh` summary for each run before taking the median).

### Primary: open-loop at fixed offered rate `RATE = ______` qps

| Candidate | Version | Hardware / OS / date | Completed qps | p50 (ms) | p95 (ms) | p99 (ms) | Lost (%) | Idle RSS mean / peak (MB) | Loaded RSS mean / peak (MB) | Binary size (bytes, MB) | Notes |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Ferrous (Phase 0) |  |  |  |  |  |  |  |  |  |  |  |
| Pi-hole FTL |  |  |  |  |  |  |  |  |  |  |  |
| AdGuard Home |  |  |  |  |  |  |  |  |  |  |  |

### Secondary: closed-loop saturation (unthrottled, concurrency = ______)

| Candidate | Version | Hardware / OS / date | Completed qps | p50 (ms) | p95 (ms) | p99 (ms) | Lost (%) | Notes |
|---|---|---|---|---|---|---|---|---|
| Ferrous (Phase 0) |  |  |  |  |  |  |  |  |
| Pi-hole FTL |  |  |  |  |  |  |  |  |
| AdGuard Home |  |  |  |  |  |  |  |  |

### Run notes template

Fill every line; do not leave a number without its context.

- Hardware / OS / kernel / date:
- CPU governor and throttled/temperature checks:
- Upstream resolver(s):
- Load generator location and transport: co-located on Pi, loopback UDP
- `dnsperf` version:
- Query file and SHA-256:
- `RATE`, `CONCURRENCY`, `DURATION`, warm-up discarded:  /  / 30 s
- Candidate versions and binary paths:
- Number of measured runs and statistic (median, min–max):
- Raw output directory:
- Deviations or invalidated runs:

## How to lie with these numbers

Every item below is a way a benchmark can be technically "real data" while giving a
false answer. Check the final table against this list before sharing it.

- **Caching on vs off, or on for one only.** An uncached forwarder is mostly an
  upstream RTT test; a cached one is mostly a local lookup test. State the cache
  setting, and never compare one candidate with cache on against another with it off
  (or a cold cache against a warm one).
- **Query mix skewed to cache hits.** Repeating `google.com A` measures a warm cache
  and nothing else. Quote the exact query file and hash; this file deliberately
  mixes likely-cached popular names, a long tail of ordinary names and ad/tracker
  names, with both A and AAAA.
- **Warm vs cold.** First queries after start include lazy allocation, empty cache,
  runtime warm-up and page faults. The first run is a warm-up and is discarded. Cold
  start is a different metric; do not quietly mix it into warm numbers.
- **Single run.** SD card stalls, Wi-Fi jitter, cron/apt jobs, thermal drift and
  scheduler noise make one run unreliable. Run at least three times (five preferred)
  on fresh processes and report the median and range, not the best run.
- **Laptop vs Pi.** macOS on Apple Silicon is not a Raspberry Pi Zero 2 W. Never fill
  Pi cells from laptop runs, cloud VMs, vendor claims or memory, and never compare a
  laptop row to a Pi row in one table. Only runs on the hardware written in the
  hardware/OS/date column count.
- **Missing p99 (or hiding loss).** An average hides tail latency; one percentile
  hides the rest. Report p50, p95 and p99 together with completed qps and loss.
  A server that drops slow queries "wins" on latency because losses are not in the
  percentile sample; read `queries_lost` every time.
- **Idle RSS reported as memory use.** Idle RSS is only the idle number. A process can
  sit small at idle and allocate heavily under load. Report idle RSS and RSS under
  load separately. On Linux, do not measure idle after loading the process: `VmHWM`
  never goes back down.
- **Closed-loop sold as open-loop.** A saturation qps number depends on concurrency
  and the load generator as much as on the server. Label the mode and concurrency;
  use the fixed-rate open-loop table for the primary comparison and keep closed-loop
  numbers as a secondary ceiling.
- **Unfair configuration.** Different upstreams, a fallback resolver on one product,
  blocklists on one product, DNSSEC on one, logging on one, or rate limiting left on
  (Pi-hole's 1000-per-60s, AdGuard Home's 20 qps) all change the result. Use the
  checklist in [What is being compared](#what-is-being-compared).
- **Apples-to-oranges binary sizes.** Compare release, same-target binaries. Do not
  strip one candidate but not another, count debug symbols, or substitute a Docker
  image or install-directory size for "binary size".
- **Cherry-picked conditions.** Mixing co-located and external load generators,
  Wi-Fi and wired upstream paths, different governors, or before/after thermal
  states breaks the "same machine, same conditions" claim. If conditions changed,
  rerun all three.

## Regenerating and expanding `queries.txt`

`queries.txt` is generated, deterministic and committed: do not hand-edit it.
Regenerate it from the repo root with:

```sh
./bench/generate-queries.sh > bench/queries.txt
```

The default file has exactly **500 unique query lines**: 84 popular/likely-cached
lines (16.8%), 84 ad/tracker lines (16.8%) and 332 ordinary long-tail lines (66.4%);
350 are `A` and 150 are `AAAA`. Lines are emitted in repeating blocks of 6
(popular, ad/tracker, ordinary, ordinary, ordinary, ordinary), with AAAA on the
4th, 7th and 10th line of every 10. Base lists are registrable domains only; extra layers
add `www.`, `api.`, `cdn.`, `mail.`, `static.`, `docs.` and `app.` subdomains.
Trackers include `doubleclick.net`, `googleadservices.com`, `scorecardresearch.com`,
`adsrvr.org` and others. With no blocklists they are simply forwarded/cached queries.

To expand the file, generate up to 1920 unique lines from the embedded lists:

```sh
./bench/generate-queries.sh --count 1000 > bench/queries.txt
```

`--count` above 1920 exits with an error rather than silently repeating a qname; for
a larger corpus add domains to the arrays in `generate-queries.sh` and regenerate
(dnsperf itself also cycles the input file if a run lasts longer than one pass).
Changing `queries.txt` changes the benchmark: record its SHA-256 and rerun all three
candidates. The committed file can be checked against the generator with:

```sh
./bench/generate-queries.sh | cmp - bench/queries.txt
```

## Running on macOS

The scripts are written to run on the stock macOS userland (bash 3.2, BSD `ps`,
`sort`, `wc`, `mktemp`, POSIX `awk`):

```sh
brew install dnsperf
./bench/load.sh --help
./bench/memory.sh --help
./bench/size.sh --help
./bench/generate-queries.sh | cmp - bench/queries.txt
```

On macOS `memory.sh` reports `platform: macos`, reads RSS with `ps -o rss=`, and
defines peak as the largest sampled RSS because `VmHWM` does not exist. `size.sh`
prints the on-disk bytes with MB in parentheses and deliberately skips the `size(1)`
section breakdown on non-Linux systems. `load.sh` is identical to the Pi workflow.

What macOS can be used for: developing and smoke-testing the scripts, and checking
Ferrous against AdGuard Home (which ships a macOS build). What it cannot be used
for: Pi-hole FTL is a Linux service, and even if run in a Linux VM/container, that
is different hardware and a different network stack. A three-way Phase 0 table must
be collected on the Pi Zero 2 W with the steps above; do not put macOS numbers in it.
macOS also has no `/sys/.../cpufreq/scaling_governor`, so the fixed-governor
requirement cannot be met there.

## Limitations to state with any result

- `dnsperf` runs on the same Pi Zero 2 W as the resolver (loopback), so client and
  server share four cores and 512 MB. This is identical for all candidates but makes
  absolute qps lower than a dedicated load-generator host would produce. Label it.
  `load.sh` also uses `dnsperf -v` so it can compute exact percentiles; that
  per-query reporting costs load-generator CPU for every candidate and is part of
  the co-located method, not a measure of the generator's maximum capacity.
- Unless a USB OTG Ethernet adapter is used, upstream traffic crosses Wi-Fi. WAN
  latency and Wi-Fi jitter affect cache misses equally for all candidates; record
  the path and conditions.
- This method covers UDP IPv4 plain DNS with one upstream and no filtering. TCP,
  DoH/DoT, DNSSEC validation, filtering with large blocklists and query logging are
  out of scope for the Phase 0 baseline and need their own fair configurations.
- The products are not identical inside. Only the settings listed in this README are
  normalised; each keeps its own defaults for threading, memory allocator and
  background services. Record versions with every result.
