#!/usr/bin/env bash
# Build static Ferrous release tarballs for the supported Linux musl targets.
# Usage: scripts/release.sh [--dry-run] [--version VERSION]
set -euo pipefail

TARGETS=(
  x86_64-unknown-linux-musl
  aarch64-unknown-linux-musl
  armv7-unknown-linux-musleabihf
  arm-unknown-linux-musleabihf
)

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

dry_run=0
version=""

usage() {
  cat <<'EOF'
Usage: scripts/release.sh [--dry-run] [--version VERSION]

Builds static release binaries for:
  x86_64-unknown-linux-musl
  aarch64-unknown-linux-musl
  armv7-unknown-linux-musleabihf
  arm-unknown-linux-musleabihf

Uses `cross` when it is on PATH (needs a running Docker daemon), otherwise
`cargo build --target` (needs the rustup target and a musl cross linker).
Outputs dist/ferrous-<version>-<target>.tar.gz and dist/SHA256SUMS.

Options:
  --dry-run       Print the plan and check prerequisites without building.
                  Reports what is missing but exits 0.
  --version VER   Override the version (default: workspace.package version in
                  Cargo.toml). A leading "v" is not stripped.
  -h, --help      Show this help.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) dry_run=1 ;;
    --version)
      [ $# -ge 2 ] || { echo "release.sh: --version needs a value" >&2; exit 2; }
      version=$2
      shift
      ;;
    --version=*) version=${1#*=} ;;
    -h|--help) usage; exit 0 ;;
    *) echo "release.sh: unknown argument: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done

have() { command -v "$1" >/dev/null 2>&1; }

workspace_version() {
  sed -n '/^\[workspace\.package\]/,/^\[/ s/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml | head -n 1
}

if [ -z "$version" ]; then
  version=$(workspace_version || true)
fi
if [ -z "$version" ]; then
  echo "release.sh: could not read the workspace version from Cargo.toml; pass --version" >&2
  exit 1
fi
case "$version" in
  *[!A-Za-z0-9._+-]*)
    echo "release.sh: invalid version '$version' (allowed: letters, digits, . _ + -)" >&2
    exit 1
    ;;
esac

host_triple=""
if have rustc; then
  host_triple=$(rustc -vV 2>/dev/null | sed -n 's/^host: //p' || true)
fi

builder="cargo"
if have cross; then
  builder="cross"
fi

target_installed() {
  local target=$1 sysroot
  if have rustup; then
    rustup target list --installed 2>/dev/null | grep -qx "$target"
  else
    sysroot=$(rustc --print sysroot 2>/dev/null) || return 1
    [ -d "$sysroot/lib/rustlib/$target/lib" ]
  fi
}

linker_candidates() {
  case "$1" in
    x86_64-unknown-linux-musl) echo "x86_64-linux-musl-gcc musl-gcc" ;;
    aarch64-unknown-linux-musl) echo "aarch64-linux-musl-gcc aarch64-linux-gnu-gcc" ;;
    armv7-unknown-linux-musleabihf) echo "armv7-linux-musleabihf-gcc arm-linux-musleabihf-gcc arm-linux-gnueabihf-gcc" ;;
    arm-unknown-linux-musleabihf) echo "arm-linux-musleabihf-gcc arm-linux-gnueabihf-gcc" ;;
    *) echo "" ;;
  esac
}

# Prints the linker command, or returns 1 when none can be found.
resolve_linker() {
  local target=$1 env_name env_val c
  env_name="CARGO_TARGET_$(printf '%s' "$target" | tr 'a-z-' 'A-Z_')_LINKER"
  eval "env_val=\${$env_name-}"
  if [ -n "$env_val" ]; then
    if [ -x "$env_val" ] || command -v "$env_val" >/dev/null 2>&1; then
      printf '%s\n' "$env_val"
      return 0
    fi
    return 1
  fi
  for c in $(linker_candidates "$target"); do
    if have "$c"; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  if [ -n "$host_triple" ] && [ "$host_triple" = "$target" ] && have cc; then
    printf '%s\n' cc
    return 0
  fi
  return 1
}

strip_candidates() {
  case "$1" in
    x86_64-unknown-linux-musl) echo "x86_64-linux-musl-strip llvm-strip strip" ;;
    aarch64-unknown-linux-musl) echo "aarch64-linux-musl-strip llvm-strip strip" ;;
    armv7-unknown-linux-musleabihf) echo "armv7-linux-musleabihf-strip arm-linux-musleabihf-strip llvm-strip strip" ;;
    arm-unknown-linux-musleabihf) echo "arm-linux-musleabihf-strip arm-linux-gnueabihf-strip llvm-strip strip" ;;
    *) echo "llvm-strip strip" ;;
  esac
}

# Prints the strip tool to use, or returns 1 when none is usable on ELF.
find_strip_tool() {
  local c
  for c in $(strip_candidates "$1"); do
    if [ "$c" = strip ]; then
      # Apple's strip cannot handle ELF; only trust a plain `strip` on Linux.
      if [ "$(uname -s)" = Linux ] && have strip; then
        printf '%s\n' strip
        return 0
      fi
    elif have "$c"; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  return 1
}

sha256_of() {
  if have sha256sum; then
    sha256sum "$1" | awk '{print $1}'
  elif have shasum; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}

# --- collect prerequisites -----------------------------------------------------
problems=""
add_problem() { problems="${problems}  $1"$'\n'; }

if [ "$builder" = cross ]; then
  if ! have docker; then
    add_problem "docker: not found (cross needs a running Docker daemon)"
  elif ! docker info >/dev/null 2>&1; then
    add_problem "docker daemon: not reachable (start Docker, or remove cross from PATH to use cargo)"
  fi
else
  if ! have cargo; then
    add_problem "cargo/rustc: not found (install Rust, or install cross with Docker)"
  else
    for target in "${TARGETS[@]}"; do
      if ! target_installed "$target"; then
        add_problem "$target: Rust target not installed (run: rustup target add $target, or install cross)"
      fi
      upper_env="CARGO_TARGET_$(printf '%s' "$target" | tr 'a-z-' 'A-Z_')_LINKER"
      if ! resolve_linker "$target" >/dev/null; then
        add_problem "$target: no working linker found (looked for \$$upper_env, then: $(linker_candidates "$target")); install a musl cross toolchain or install cross (Docker)"
      fi
    done
  fi
fi

# --- plan ----------------------------------------------------------------------
echo "Ferrous release plan"
echo "  version:  $version"
echo "  repo:     $ROOT"
if [ "$builder" = cross ]; then
  echo "  builder:  cross (Docker)"
else
  echo "  builder:  cargo build --target (cross not found on PATH)"
fi
echo "  strip:    auto (per-target *-strip, then llvm-strip, then strip on Linux)"
for target in "${TARGETS[@]}"; do
  strip_tool=$(find_strip_tool "$target" || true)
  [ -n "$strip_tool" ] || strip_tool="none (binary will stay unstripped)"
  echo "  target:   $target"
  if [ "$builder" = cross ]; then
    echo "    build:    cross build --release --locked --target $target"
  else
    echo "    build:    cargo build --release --locked --target $target"
  fi
  echo "    binary:   target/$target/release/ferrous (or \$CARGO_TARGET_DIR)"
  echo "    strip:    $strip_tool"
  echo "    artifact: dist/ferrous-${version}-${target}.tar.gz"
done
echo "  checksums:  dist/SHA256SUMS"

if [ -n "$problems" ]; then
  echo "Missing prerequisites:"
  printf '%s' "$problems"
else
  echo "Prerequisites: ok"
fi

if [ "$dry_run" -eq 1 ]; then
  echo "Dry run: nothing was built."
  exit 0
fi

if [ -n "$problems" ]; then
  echo "release.sh: prerequisites missing; nothing was built. Install them or use --dry-run." >&2
  exit 1
fi

# --- build ---------------------------------------------------------------------
artifact_dir="${CARGO_TARGET_DIR:-target}"
case "$artifact_dir" in
  /*) ;;
  *) artifact_dir="$ROOT/$artifact_dir" ;;
esac

stage=$(mktemp -d "${TMPDIR:-/tmp}/ferrous-release.XXXXXX")
cleanup() { rm -rf "$stage"; }
trap cleanup EXIT

for target in "${TARGETS[@]}"; do
  echo "==> building $target"
  if [ "$builder" = cross ]; then
    cross build --release --locked --target "$target"
  else
    cargo build --release --locked --target "$target"
  fi

  bin="$artifact_dir/$target/release/ferrous"
  if [ ! -f "$bin" ]; then
    echo "release.sh: build finished but $bin is missing; refusing to publish partial results" >&2
    exit 1
  fi

  strip_tool=$(find_strip_tool "$target" || true)
  if [ -n "$strip_tool" ]; then
    "$strip_tool" "$bin" || { echo "release.sh: '$strip_tool' failed on $bin" >&2; exit 1; }
  else
    echo "release.sh: warning: no strip tool found; $target binary is unstripped" >&2
  fi

  mkdir -p "$stage/$target/ui"
  cp "$bin" "$stage/$target/ferrous"
  chmod 0755 "$stage/$target/ferrous"
  cp -R "$ROOT/ui/dist/." "$stage/$target/ui/"
  cp "$ROOT/packaging/ferrous.service" "$stage/$target/ferrous.service"
  cp "$ROOT/update.sh" "$stage/$target/update.sh"
done

# Package only after every target built, so a failure never yields a partial dist.
dist="$ROOT/dist"
mkdir -p "$dist"
sums="$stage/SHA256SUMS"
: > "$sums"
for target in "${TARGETS[@]}"; do
  name="ferrous-${version}-${target}.tar.gz"
  COPYFILE_DISABLE=1 tar -C "$stage/$target" -czf "$dist/$name" ferrous ui ferrous.service update.sh
  printf '%s  %s\n' "$(sha256_of "$dist/$name")" "$name" >> "$sums"
done
cp "$sums" "$dist/SHA256SUMS"

echo "==> wrote:"
for target in "${TARGETS[@]}"; do
  echo "    dist/ferrous-${version}-${target}.tar.gz"
done
echo "    dist/SHA256SUMS"
