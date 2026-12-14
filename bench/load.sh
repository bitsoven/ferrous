#!/usr/bin/env bash
# load.sh - run a UDP DNS load test with dnsperf and print a clean summary.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: bench/load.sh [options]

Run a UDP DNS load test with dnsperf against one resolver and print a summary
block. dnsperf is run with -v so per-query latencies can be collected; the
per-query lines are not stored, only the summary and exact percentiles are
printed.

Options:
  --target HOST:PORT   Resolver to test (default: 127.0.0.1:5353)
  --queries FILE       dnsperf query file (default: bench/queries.txt)
  --concurrency N      Maximum queries in flight (dnsperf -q; default: 100)
  --duration N         Run length in seconds (dnsperf -l; default: 30)
  --rate N             Fixed offered load in queries/sec (dnsperf -Q). Omit for
                       closed-loop, unthrottled saturation. With --rate this is
                       an open-loop offered rate; keep concurrency high enough
                       that dnsperf can actually offer it.
  -h, --help           Show this help and exit

Output goes to stdout. Progress and warnings go to stderr. Exit status is
non-zero if dnsperf fails or no query completes.

Requires: dnsperf in PATH, bash, POSIX awk, sort, mktemp, wc, head, tail.
EOF
}

die() {
  printf 'load.sh: %s\n' "$*" >&2
  exit 2
}

print_install_help() {
  cat >&2 <<'EOF'
load.sh: dnsperf was not found in PATH.

Install it, then re-run this script:
  macOS (Homebrew):      brew install dnsperf
  Debian/Ubuntu/Pi OS:   sudo apt-get update && sudo apt-get install -y dnsperf
  Fedora:                sudo dnf install -y dnsperf
  Arch:                  sudo pacman -S --needed dnsperf

Or build from source:
  https://codeberg.org/DNS-OARC/dnsperf
EOF
}

target="127.0.0.1:5353"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
queries="$script_dir/queries.txt"
concurrency=100
duration=30
rate=""

while (($# > 0)); do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --target|--queries|--concurrency|--duration|--rate)
      if (($# < 2)); then
        die "missing value for $1"
      fi
      case "$1" in
        --target) target="$2" ;;
        --queries) queries="$2" ;;
        --concurrency) concurrency="$2" ;;
        --duration) duration="$2" ;;
        --rate) rate="$2" ;;
      esac
      shift 2
      ;;
    *)
      die "unknown argument: $1 (try --help)"
      ;;
  esac
done

uint_re='^[1-9][0-9]*$'
nonneg_re='^[0-9]+$'
dec_re='^[0-9]+([.][0-9]+)?$'

[[ "$target" == *:* ]] || die "--target must be HOST:PORT (got: $target)"
host="${target%:*}"
port="${target##*:}"
host="${host#[}"
host="${host%]}"
[[ -n "$host" ]] || die "--target host is empty (got: $target)"
[[ "$port" =~ $nonneg_re ]] || die "--target port must be numeric (got: $port)"
((${#port} <= 5)) || die "--target port is out of range (got: $port)"
port_num=$((10#$port))
if ((port_num < 1 || port_num > 65535)); then
  die "--target port is out of range (got: $port)"
fi

[[ "$concurrency" =~ $uint_re ]] || die "--concurrency must be a positive integer (got: $concurrency)"
[[ "$duration" =~ $uint_re ]] || die "--duration must be a positive integer number of seconds (got: $duration)"
if [[ -n "$rate" ]]; then
  [[ "$rate" =~ $uint_re ]] || die "--rate must be a positive integer number of queries/sec (got: $rate)"
fi
[[ -f "$queries" ]] || die "--queries file not found: $queries"
[[ -r "$queries" ]] || die "--queries file is not readable: $queries"
[[ -s "$queries" ]] || die "--queries file is empty: $queries"

if ! command -v dnsperf >/dev/null 2>&1; then
  print_install_help
  exit 127
fi

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/ferrous-load.XXXXXX")"
cleanup() {
  rm -rf "$tmpdir"
}
trap cleanup EXIT

lat_file="$tmpdir/latencies"
sorted_file="$tmpdir/latencies.sorted"
stats_file="$tmpdir/stats"
err_file="$tmpdir/dnsperf.err"
: >"$lat_file"

dnsperf_args=(-s "$host" -p "$port_num" -d "$queries" -l "$duration" -q "$concurrency" -v)
if [[ -n "$rate" ]]; then
  dnsperf_args+=(-Q "$rate")
  printf 'load.sh: dnsperf %ss -> %s, offered rate %s qps, concurrency %s (open-loop)\n' \
    "$duration" "$target" "$rate" "$concurrency" >&2
else
  printf 'load.sh: dnsperf %ss -> %s, unthrottled, concurrency %s (closed-loop)\n' \
    "$duration" "$target" "$concurrency" >&2
fi

# Stream dnsperf's verbose output through awk: keep per-query latencies and the
# final statistics only, so a high-QPS run does not leave a huge log on disk.
if ! dnsperf "${dnsperf_args[@]}" 2>"$err_file" |
  awk -v lat_file="$lat_file" '
    BEGIN {
      sent = "?"; completed = "?"; lost = "?"; runtime = "?"
      qps = "?"; avg = "?"; min = "?"; max = "?"
    }
    /^> [A-Z]+ / {
      t = $NF
      if (t ~ /^[0-9]+\.[0-9]+$/) {
        print t >> lat_file
      }
      next
    }
    /^[[:space:]]*Queries sent:/ { sent = $NF }
    /^[[:space:]]*Queries completed:/ { completed = $3 }
    /^[[:space:]]*Queries lost:/ { lost = $3 }
    /^[[:space:]]*Run time \(s\):/ { runtime = $NF }
    /^[[:space:]]*Queries per second:/ { qps = $NF }
    /^[[:space:]]*Average Latency \(s\):/ {
      avg = $4
      min = $6
      max = $8
      gsub(/[(),]/, "", min)
      gsub(/[(),]/, "", max)
    }
    END {
      printf "%s %s %s %s %s %s %s %s\n", sent, completed, lost, runtime, qps, avg, min, max
    }
  ' >"$stats_file"; then
  printf 'load.sh: dnsperf failed for %s\n' "$target" >&2
  if [[ -s "$err_file" ]]; then
    cat "$err_file" >&2
  fi
  exit 1
fi

read -r sent completed lost runtime qps avg min max <<<"$(cat "$stats_file")"

if [[ ! "$sent" =~ $nonneg_re || ! "$completed" =~ $nonneg_re || ! "$lost" =~ $nonneg_re ||
      ! "$runtime" =~ $dec_re || ! "$qps" =~ $dec_re ]]; then
  printf 'load.sh: could not parse dnsperf statistics for %s\n' "$target" >&2
  if [[ -s "$err_file" ]]; then
    cat "$err_file" >&2
  fi
  exit 1
fi

lat_count=$(( $(wc -l <"$lat_file") ))
p50_ms="n/a"
p95_ms="n/a"
p99_ms="n/a"
avg_ms="n/a"
min_ms="n/a"
max_ms="n/a"

if ((completed > 0)); then
  if ((lat_count == 0)); then
    printf 'load.sh: dnsperf completed %s queries but no per-query latencies were captured with -v; cannot compute p50/p95/p99\n' "$completed" >&2
    exit 1
  fi
  if ((lat_count != completed)); then
    printf 'load.sh: warning: captured %s latency samples for %s completed queries\n' "$lat_count" "$completed" >&2
  fi
  for value in "$avg" "$min" "$max"; do
    if [[ ! "$value" =~ $dec_re ]]; then
      printf 'load.sh: could not parse dnsperf latency statistics for %s\n' "$target" >&2
      exit 1
    fi
  done

  LC_ALL=C sort -n "$lat_file" >"$sorted_file"

  # Nearest-rank percentiles: rank = ceil(p/100 * n), 1-based.
  p50_s="$(head -n "$(((50 * lat_count + 99) / 100))" "$sorted_file" | tail -n 1)"
  p95_s="$(head -n "$(((95 * lat_count + 99) / 100))" "$sorted_file" | tail -n 1)"
  p99_s="$(head -n "$(((99 * lat_count + 99) / 100))" "$sorted_file" | tail -n 1)"

  to_ms() {
    awk -v v="$1" 'BEGIN { printf "%.3f", v * 1000 }'
  }
  p50_ms="$(to_ms "$p50_s")"
  p95_ms="$(to_ms "$p95_s")"
  p99_ms="$(to_ms "$p99_s")"
  avg_ms="$(to_ms "$avg")"
  min_ms="$(to_ms "$min")"
  max_ms="$(to_ms "$max")"
fi

completed_pct="$(awk -v n="$completed" -v d="$sent" 'BEGIN { printf "%.2f", (d > 0 ? 100 * n / d : 0) }')"
lost_pct="$(awk -v n="$lost" -v d="$sent" 'BEGIN { printf "%.2f", (d > 0 ? 100 * n / d : 0) }')"

row() {
  printf '  %-22s %s\n' "$1" "$2"
}

printf '======== Ferrous load summary ========\n'
row "target" "$target (UDP)"
row "queries_file" "$queries"
if [[ -n "$rate" ]]; then
  row "mode" "open-loop, fixed offered rate ${rate} qps"
else
  row "mode" "closed-loop, unthrottled"
fi
row "concurrency" "$concurrency (max in flight)"
row "run_time_s" "$runtime"
row "queries_sent" "$sent"
row "queries_completed" "$completed ($completed_pct%)"
row "queries_lost" "$lost ($lost_pct%)"
row "throughput_qps" "$qps (completed responses / run_time_s)"
row "latency_samples" "$lat_count"
row "latency_min_ms" "$min_ms"
row "latency_avg_ms" "$avg_ms"
row "latency_p50_ms" "$p50_ms"
row "latency_p95_ms" "$p95_ms"
row "latency_p99_ms" "$p99_ms"
row "latency_max_ms" "$max_ms"
printf '======================================\n'

if ((completed == 0)); then
  printf 'load.sh: no queries completed; check the target and rerun\n' >&2
  exit 1
fi
