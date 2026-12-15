#!/bin/sh
# Ferrous updater: checks GitHub for the latest release and installs it in place.
#
#   sudo ferrous-update        # update if a newer release exists
#   ferrous-update --check     # only report installed vs latest
#
# Standalone (no prior install needed):
#   curl -fsSL https://raw.githubusercontent.com/bitsoven/ferrous/main/update.sh | sudo sh
#
# Prefer downloading the versioned update.sh (or tarball) from a GitHub release
# over piping the moving main branch to a root shell; releases publish SHA-256
# checksums (they are not signed yet).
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
installed binary, downloads it, verifies SHA256SUMS, stages the new binary, admin
UI, updater and unit, swaps them in with rollback on failure, and restarts the
systemd service.

  --check            Only report installed and latest versions; change nothing
  --version vX.Y.Z   Compare against / install this release instead of latest
  --prefix DIR       Install prefix (default: /usr/local, or the prefix this
                     script was installed under)
  --dry-run          Print the plan without downloading or changing anything
  -h, --help         Show this help

Run --check without sudo; updating a system install needs root.
Prefer running the copy from a versioned GitHub release over piping main to sh;
release checksums are SHA-256 only and not signed.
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
unit_dir="/etc/systemd/system"
unit_file="$unit_dir/ferrous.service"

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

# --- staging & rollback setup --------------------------------------------------
mkdir -p "$bin_dir" "$share_dir"

new_bin="$bin_dir/.ferrous.new.$$"
prev_bin="$bin_dir/.ferrous.prev.$$"
new_update="$bin_dir/.ferrous-update.new.$$"
prev_update="$bin_dir/.ferrous-update.prev.$$"
new_ui="$share_dir/.ferrous-ui.new.$$"
prev_ui="$share_dir/.ferrous-ui.prev.$$"
failed_ui="$share_dir/.ferrous-ui.failed.$$"
new_unit="$unit_dir/.ferrous.service.new.$$"
prev_unit="$unit_dir/.ferrous.service.prev.$$"

swapping=0
had_ui=0
had_update=0
have_new_update=0
have_new_unit=0
bin_swapped=0
ui_saved=0
ui_installed=0
update_swapped=0
update_installed=0
unit_swapped=0
use_systemd=0

if [ -d "$ui_dir" ]; then
  had_ui=1
fi
if [ -f "$bin_dir/ferrous-update" ]; then
  had_update=1
fi
if [ -f "$tmp/unpacked/update.sh" ]; then
  have_new_update=1
fi
if [ "$PREFIX" = "/usr/local" ] && [ -f "$unit_file" ] && have systemctl; then
  use_systemd=1
  if [ -f "$tmp/unpacked/ferrous.service" ]; then
    have_new_unit=1
  fi
fi

rollback() {
  set +e
  trap '' INT TERM HUP
  echo "ferrous-update: rolling back to v$installed" >&2
  if [ "$unit_swapped" = 1 ] && [ -f "$prev_unit" ]; then
    mv -f "$prev_unit" "$unit_file" || echo "ferrous-update: warning: could not restore $unit_file from $prev_unit" >&2
  fi
  if [ "$bin_swapped" = 1 ] && [ -f "$prev_bin" ]; then
    mv -f "$prev_bin" "$bin_dir/ferrous" || echo "ferrous-update: warning: could not restore $bin_dir/ferrous from $prev_bin" >&2
  fi
  if [ -f "$prev_update" ]; then
    mv -f "$prev_update" "$bin_dir/ferrous-update" || echo "ferrous-update: warning: could not restore $bin_dir/ferrous-update from $prev_update" >&2
  elif [ "$update_installed" = 1 ]; then
    rm -f "$bin_dir/ferrous-update" || true
  fi
  if [ "$ui_installed" = 1 ] && [ -e "$ui_dir" ]; then
    if ! mv "$ui_dir" "$failed_ui"; then
      rm -rf "$ui_dir" || true
    fi
  fi
  if [ "$ui_saved" = 1 ] && [ -d "$prev_ui" ]; then
    mv "$prev_ui" "$ui_dir" || echo "ferrous-update: warning: could not restore $ui_dir from $prev_ui" >&2
  fi
  rm -rf "$failed_ui" || true
  if [ "$use_systemd" = 1 ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    if ! systemctl restart ferrous; then
      echo "ferrous-update: warning: old service failed to restart; check: journalctl -u ferrous -n 30" >&2
    fi
  fi
}

cleanup() {
  rc=$?
  set +e
  # Reset EXIT, HUP, INT and TERM traps with POSIX signal numbers.
  trap - 0 1 2 15
  if [ "$swapping" = 1 ]; then
    rollback
  fi
  rm -rf "$tmp" || true
  rm -f "$new_bin" "$new_update" "$new_unit" || true
  rm -rf "$new_ui" "$failed_ui" || true
  if [ "$swapping" = 0 ]; then
    rm -f "$prev_bin" "$prev_update" "$prev_unit" || true
    rm -rf "$prev_ui" || true
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# --- stage on the same filesystem as the targets -------------------------------
echo "==> staging v$latest"
cp "$tmp/unpacked/ferrous" "$new_bin" || die "could not stage binary (disk full?)"
chmod 0755 "$new_bin" || die "could not chmod staged binary"
if [ "$have_new_update" = 1 ]; then
  cp "$tmp/unpacked/update.sh" "$new_update" || die "could not stage updater (disk full?)"
  chmod 0755 "$new_update" || die "could not chmod staged updater"
fi
mkdir -p "$new_ui" || die "could not create staged UI directory (disk full?)"
cp -R "$tmp/unpacked/ui/." "$new_ui/" || die "could not stage admin UI (disk full?)"
chmod -R a+rX "$new_ui" || die "could not set staged UI permissions"
if [ "$have_new_unit" = 1 ]; then
  cp "$tmp/unpacked/ferrous.service" "$new_unit" || die "could not stage systemd unit (disk full?)"
  chmod 0644 "$new_unit" || die "could not chmod staged systemd unit"
fi

# --- install: swap via rename on the same filesystem ---------------------------
echo "==> installing v$latest"
swapping=1

bin_swapped=1
mv "$bin_dir/ferrous" "$prev_bin" || die "could not back up current binary"
mv "$new_bin" "$bin_dir/ferrous" || die "could not install new binary"

if [ "$had_ui" = 1 ]; then
  ui_saved=1
  mv "$ui_dir" "$prev_ui" || die "could not back up admin UI"
  ui_installed=1
  mv "$new_ui" "$ui_dir" || die "could not install admin UI"
else
  ui_installed=1
  mv "$new_ui" "$ui_dir" || die "could not install admin UI"
fi

if [ "$have_new_update" = 1 ]; then
  if [ "$had_update" = 1 ]; then
    update_swapped=1
    mv "$bin_dir/ferrous-update" "$prev_update" || die "could not back up updater"
  fi
  update_installed=1
  mv "$new_update" "$bin_dir/ferrous-update" || die "could not install updater"
fi

if [ "$have_new_unit" = 1 ]; then
  unit_swapped=1
  mv "$unit_file" "$prev_unit" || die "could not back up systemd unit"
  mv "$new_unit" "$unit_file" || die "could not install systemd unit"
fi

if [ "$use_systemd" = 1 ]; then
  # Release units carry policy updates (e.g. AF_NETLINK for device discovery,
  # UMask and StateDirectoryMode).
  systemctl daemon-reload >/dev/null 2>&1 || die "systemctl daemon-reload failed"
  systemctl restart ferrous || die "systemctl restart ferrous failed"
fi

now=$("$bin_dir/ferrous" --version 2>/dev/null | awk 'NR==1 {print $NF}') || true
if [ "$now" != "$latest" ]; then
  die "$bin_dir/ferrous reports v${now:-unknown}, expected v$latest"
fi

swapping=0
if [ "$use_systemd" = 1 ]; then
  echo "==> ferrous service restarted"
else
  echo "==> restart the ferrous process to run v$latest"
fi

echo
echo "Ferrous updated: v$installed -> v$latest."
