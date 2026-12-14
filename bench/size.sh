#!/usr/bin/env bash
# size.sh - report the on-disk size of a binary, plus section sizes on Linux.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: bench/size.sh [--] PATH

Report the on-disk size of PATH in bytes with MB in parentheses. On Linux,
if size(1) is installed, also print its section breakdown (text/data/bss).
On macOS and other non-Linux systems the size(1) breakdown is skipped.

Options:
  -h, --help   Show this help and exit
EOF
}

die() {
  printf 'size.sh: %s\n' "$*" >&2
  exit 2
}

binary=""
while (($# > 0)); do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      die "unknown argument: $1 (try --help)"
      ;;
    *)
      if [[ -n "$binary" ]]; then
        die "expected one binary path, got extra argument: $1"
      fi
      binary="$1"
      shift
      ;;
  esac
done

if (($# > 0)); then
  if [[ -n "$binary" || $# -gt 1 ]]; then
    die "expected exactly one binary path"
  fi
  binary="$1"
fi

[[ -n "$binary" ]] || die "missing binary path (try --help)"
[[ -e "$binary" ]] || die "binary not found: $binary"
[[ -f "$binary" ]] || die "not a regular file: $binary"
[[ -r "$binary" ]] || die "binary is not readable: $binary"

bytes="$(wc -c <"$binary" | tr -d '[:space:]')"
[[ "$bytes" =~ ^[0-9]+$ ]] || die "could not determine size of: $binary"
mb="$(awk -v b="$bytes" 'BEGIN { printf "%.2f", b / 1048576 }')"

printf '======== Ferrous binary size ========\n'
printf '  %-10s %s\n' "binary:" "$binary"
printf '  %-10s %s bytes (%s MB)\n' "size:" "$bytes" "$mb"

if [[ "$(uname -s)" == "Linux" ]] && command -v size >/dev/null 2>&1; then
  printf '\nsize(1) section breakdown:\n'
  if ! size "$binary"; then
    printf 'size.sh: note: size(1) could not read %s (not an ELF binary?)\n' "$binary" >&2
  fi
fi

printf '====================================\n'
