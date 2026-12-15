#!/bin/sh
# Ferrous updater: checks GitHub for the latest release and installs it in place.
#
#   sudo ferrous-update        # update if a newer release exists
#   ferrous-update --check     # only report installed vs latest
#
# Standalone (no prior install needed):
#   curl -fsSL https://raw.githubusercontent.com/bitsoven/ferrous/main/update.sh | sudo sh
set -eu

REPO="bitsoven/ferrous"
RELEASES="https://github.com/${REPO}/releases/download"
API="https://api.github.com/repos/${REPO}/releases/latest"
PREFIX="${PREFIX:-/usr/local}"
PREFIX_SET=0
TARGET_VERSION=""
CHECK=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: ferrous-update [options]

Checks the latest Ferrous release on GitHub and, when it is newer than the
installed binary, downloads it, verifies SHA256SUMS, replaces the binary and
admin UI, and restarts the systemd service.

  --check            Only report installed and latest versions; change nothing
  --version vX.Y.Z   Compare against / install this release instead of latest
  --prefix DIR       Install prefix (default: /usr/local, or the prefix this
                     script was installed under)
  --dry-run          Print the plan without downloading or changing anything
  -h, --help         Show this help

Run --check without sudo; updating a system install needs root.
EOF
}

die() {
  printf 'ferrous-update: %s\n' "$*" >&2
  exit 1
}

have() {
  command -v "$1" >/dev/null 2>&1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --check)
      CHECK=1
      shift
      ;;
    --version)
      [ $# -ge 2 ] || die "missing value for --version"
      TARGET_VERSION="$2"
      shift 2
      ;;
    --prefix)
      [ $# -ge 2 ] || die "missing value for --prefix"
      PREFIX="$2"
      PREFIX_SET=1
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (try --help)"
      ;;
  esac
done

# Installed as <prefix>/bin/ferrous-update: default to that prefix.
if [ "$PREFIX_SET" = 0 ]; then
  case "$0" in
    */ferrous-update)
      self_bin=$(cd "$(dirname "$0")" && pwd)
      if [ -x "$self_bin/ferrous" ]; then
        PREFIX=$(dirname "$self_bin")
      fi
      ;;
  esac
fi

if [ "$PREFIX" = "/usr/local" ]; then
  bin_dir="/usr/local/bin"
  share_dir="/usr/share/ferrous"
else
  bin_dir="$PREFIX/bin"
  share_dir="$PREFIX/share/ferrous"
fi
ui_dir="$share_dir/ui"

# --- platform ------------------------------------------------------------------
os=$(uname -s 2>/dev/null || echo unknown)
[ "$os" = Linux ] || die "only Linux is supported by this updater (found $os)"
arch=$(uname -m 2>/dev/null || echo unknown)
case "$arch" in
  x86_64|amd64) target="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) target="aarch64-unknown-linux-musl" ;;
  armv7l|armv7) target="armv7-unknown-linux-musleabihf" ;;
  armv6l|armv6) target="arm-unknown-linux-musleabihf" ;;
  *) die "unsupported architecture: $arch" ;;
esac

have curl || die "curl is required"

# --- installed version ---------------------------------------------------------
[ -x "$bin_dir/ferrous" ] ||
  die "no ferrous binary at $bin_dir/ferrous; install it first (install.sh or pass --prefix)"
installed=$("$bin_dir/ferrous" --version 2>/dev/null | awk 'NR==1 {print $NF}') || true
case "$installed" in
  [0-9]*) ;;
  *) die "could not read the installed version from $bin_dir/ferrous --version" ;;
esac

# --- target release ------------------------------------------------------------
if [ -n "$TARGET_VERSION" ]; then
  latest_tag="$TARGET_VERSION"
else
  json=$(curl -fsSL "$API" 2>/dev/null) || json=""
  latest_tag=$(printf '%s' "$json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
  [ -n "$latest_tag" ] || die "could not query the latest release on GitHub; pass --version vX.Y.Z"
fi
latest="${latest_tag#v}"
latest="${latest#V}"
case "$latest" in
  [0-9]*) ;;
  *) die "could not parse release version from '$latest_tag'" ;;
esac

newest=$(printf '%s\n%s\n' "$installed" "$latest" | sort -V | tail -n 1)
if [ "$installed" = "$latest" ]; then
  echo "Ferrous is up to date (v$installed)."
  exit 0
fi
if [ "$newest" = "$installed" ]; then
  echo "Ferrous v$installed is newer than v$latest; nothing to do."
  exit 0
fi

echo "Update available: v$installed -> v$latest"
if [ "$CHECK" = 1 ]; then
  echo "Release: https://github.com/${REPO}/releases/tag/${latest_tag}"
  echo "Run 'sudo ferrous-update' to install it."
  exit 0
fi

root=0
if [ "$(id -u)" = 0 ]; then
  root=1
fi
if [ "$root" = 0 ] && [ "$PREFIX_SET" = 0 ]; then
  die "updating needs root: run 'sudo ferrous-update' (or pass --prefix for a user install)"
fi

have tar || die "tar is required"
have sha256sum || die "sha256sum is required (coreutils)"

name="ferrous-${latest}-${target}.tar.gz"
url="${RELEASES}/${latest_tag}/${name}"
echo "  target:   $target"
echo "  binary:   $bin_dir/ferrous"
echo "  ui:       $ui_dir"

if [ "$DRY_RUN" = 1 ]; then
  echo "  download: $url"
  echo "Dry run: nothing was changed."
  exit 0
fi

# --- download & verify ---------------------------------------------------------
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ferrous-update.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "==> downloading $name"
curl -fsSL "$url" -o "$tmp/$name" || die "download failed: $url"
curl -fsSL "${RELEASES}/${latest_tag}/SHA256SUMS" -o "$tmp/SHA256SUMS" ||
  die "could not download SHA256SUMS"
# Match the exact filename: an empty pipe would make `sha256sum -c -` succeed.
(cd "$tmp" && awk -v n="$name" '$2 == n' SHA256SUMS > verify.sum &&
  [ -s verify.sum ] && sha256sum -c verify.sum >/dev/null) ||
  die "checksum verification failed for $name"

mkdir -p "$tmp/unpacked"
tar -C "$tmp/unpacked" -xzf "$tmp/$name"
[ -x "$tmp/unpacked/ferrous" ] || die "archive has no ferrous binary"
[ -f "$tmp/unpacked/ui/index.html" ] || die "archive has no admin UI (ui/index.html)"

# --- install -------------------------------------------------------------------
echo "==> installing v$latest"
mkdir -p "$bin_dir" "$share_dir"

# Rename over the running binary; overwriting it in place fails with ETXTBSY.
cp "$tmp/unpacked/ferrous" "$bin_dir/.ferrous.update"
chmod 0755 "$bin_dir/.ferrous.update"
mv -f "$bin_dir/.ferrous.update" "$bin_dir/ferrous"

rm -rf "$ui_dir"
mkdir -p "$ui_dir"
cp -R "$tmp/unpacked/ui/." "$ui_dir/"

if [ -f "$tmp/unpacked/update.sh" ]; then
  cp "$tmp/unpacked/update.sh" "$bin_dir/.ferrous-update.update"
  chmod 0755 "$bin_dir/.ferrous-update.update"
  mv -f "$bin_dir/.ferrous-update.update" "$bin_dir/ferrous-update"
fi

if [ -f /etc/systemd/system/ferrous.service ] && [ "$PREFIX" = "/usr/local" ] && have systemctl; then
  # Release units carry policy updates (e.g. AF_NETLINK for device discovery).
  if [ -f "$tmp/unpacked/ferrous.service" ]; then
    cp "$tmp/unpacked/ferrous.service" /etc/systemd/system/ferrous.service
    chmod 0644 /etc/systemd/system/ferrous.service
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if systemctl restart ferrous; then
    echo "==> ferrous service restarted"
  else
    echo "ferrous-update: warning: service restart failed; check: journalctl -u ferrous -n 30" >&2
  fi
else
  echo "==> restart the ferrous process to run v$latest"
fi

now=$("$bin_dir/ferrous" --version 2>/dev/null | awk 'NR==1 {print $NF}') || true
if [ "$now" != "$latest" ]; then
  echo "ferrous-update: warning: $bin_dir/ferrous reports v$now, expected v$latest" >&2
fi

echo
echo "Ferrous updated: v$installed -> v$latest."
