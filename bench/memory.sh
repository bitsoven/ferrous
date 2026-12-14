#!/usr/bin/env bash
# memory.sh - sample RSS of one process and print mean and peak in KB and MB.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: bench/memory.sh --pid PID [--samples N] [--interval S]

Sample the resident set size (RSS) of a running process.

Options:
  --pid PID        Process ID to sample (required)
  --samples N      Number of samples to take (default: 10)
  --interval S     Seconds between samples, may be fractional (default: 1)
  -h, --help       Show this help and exit

On Linux this reads VmRSS and VmHWM from /proc/PID/status: the mean is the
mean of the VmRSS samples and the peak is the process-lifetime VmHWM. On
macOS (and other systems without /proc) it falls back to ps -o rss=; the peak
is then the largest sampled RSS. 1 KB here is 1024 bytes, as reported by both
/proc and ps.

For a clean idle/loaded comparison, measure idle on a freshly started process
before any load: VmHWM is a lifetime high-water mark and never goes down.
EOF
}

die() {
  printf 'memory.sh: %s\n' "$*" >&2
  exit 2
}

pid=""
samples=10
interval=1

while (($# > 0)); do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --pid|--samples|--interval)
      if (($# < 2)); then
        die "missing value for $1"
      fi
      case "$1" in
        --pid) pid="$2" ;;
        --samples) samples="$2" ;;
        --interval) interval="$2" ;;
      esac
      shift 2
      ;;
    *)
      die "unknown argument: $1 (try --help)"
      ;;
  esac
done

uint_re='^[1-9][0-9]*$'
[[ -n "$pid" ]] || die "--pid is required"
[[ "$pid" =~ $uint_re ]] || die "--pid must be a positive integer (got: $pid)"
[[ "$samples" =~ $uint_re ]] || die "--samples must be a positive integer (got: $samples)"

dec_re='^[0-9]+([.][0-9]+)?$'
[[ "$interval" =~ $dec_re ]] || die "--interval must be a positive number of seconds (got: $interval)"
[[ "$interval" =~ [1-9] ]] || die "--interval must be greater than zero (got: $interval)"

case "$(uname -s)" in
  Linux) platform="linux" ;;
  Darwin) platform="macos" ;;
  *) platform="ps" ;;
esac

rss_total=0
peak_kb=0
if [[ "$platform" == "linux" ]]; then
  peak_source="VmHWM (process-lifetime high-water mark)"
else
  peak_source="max sampled RSS (no VmHWM on this platform)"
fi

i=0
while ((i < samples)); do
  if [[ "$platform" == "linux" ]]; then
    status_file="/proc/$pid/status"
    if [[ ! -r "$status_file" ]]; then
      die "cannot read $status_file (does PID $pid exist, and is it owned by this user?)"
    fi
    rss=""
    hwm=""
    while read -r key value _rest; do
      case "$key" in
        VmRSS:) rss="$value" ;;
        VmHWM:) hwm="$value" ;;
      esac
    done <"$status_file"
    [[ "$rss" =~ $uint_re ]] || die "could not read VmRSS for PID $pid (did the process exit?)"
    [[ "$hwm" =~ $uint_re ]] || die "could not read VmHWM for PID $pid (did the process exit?)"
    sample_peak="$hwm"
  else
    line="$(ps -o rss= -p "$pid" 2>/dev/null || true)"
    rss=""
    read -r rss _rest <<<"$line" || true
    [[ "$rss" =~ $uint_re ]] || die "could not read RSS for PID $pid with ps (did the process exit?)"
    sample_peak="$rss"
  fi

  rss_total=$((rss_total + rss))
  if ((sample_peak > peak_kb)); then
    peak_kb="$sample_peak"
  fi

  i=$((i + 1))
  if ((i < samples)); then
    sleep "$interval"
  fi
done

awk -v pid="$pid" -v platform="$platform" -v samples="$samples" \
  -v interval="$interval" -v sum="$rss_total" -v peak="$peak_kb" \
  -v peak_source="$peak_source" '
  BEGIN {
    mean = sum / samples
    printf "======== Ferrous memory summary ========\n"
    printf "  %-14s %s\n", "pid:", pid
    printf "  %-14s %s\n", "platform:", platform
    printf "  %-14s %s\n", "samples:", samples
    printf "  %-14s %s\n", "interval_s:", interval
    printf "  %-14s %s\n", "peak_source:", peak_source
    printf "  %-14s %.2f\n", "rss_mean_kb:", mean
    printf "  %-14s %.2f\n", "rss_peak_kb:", peak
    printf "  %-14s %.2f\n", "rss_mean_mb:", mean / 1024
    printf "  %-14s %.2f\n", "rss_peak_mb:", peak / 1024
    printf "========================================\n"
  }'
