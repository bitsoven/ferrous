#!/bin/sh
# Ferrous installer.
#
#   curl -fsSL https://raw.githubusercontent.com/bitsoven/ferrous/main/install.sh | sudo sh
#
# Prefer downloading the versioned install.sh (or tarball) from a GitHub release
# over piping the moving main branch to a root shell; releases publish SHA-256
# checksums (they are not signed yet).
#
# Installs a static binary + admin UI, writes a starter config, creates a system
# user and (when systemd is present) a hardened service. Linux only.
set -eu

REPO="bitsoven/ferrous"
RELEASES="https://github.com/${REPO}/releases/download"
VERSION="${VERSION:-}"
PREFIX="${PREFIX:-/usr/local}"
PREFIX_SET=0
NO_SERVICE=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: install.sh [options]

  --version vX.Y.Z   Install a specific release (default: latest)
  --prefix DIR       Install prefix (default: /usr/local; non-root installs
                     also disable the systemd service)
  --no-service       Do not install or start a systemd service
  --dry-run          Print what would happen and exit
  -h, --help         Show this help

Run as root (or with sudo) for a system install:
  curl -fsSL https://raw.githubusercontent.com/bitsoven/ferrous/main/install.sh | sudo sh

Prefer downloading install.sh from a versioned GitHub release (or the release
tarball) and running it locally; piping the moving main branch to sudo sh is a
convenience, not the recommended path. Release checksums are SHA-256 only
and are not signed yet.
EOF
}

die() {
  printf 'install.sh: %s\n' "$*" >&2
  exit 1
}

have() {
  command -v "$1" >/dev/null 2>&1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || die "missing value for --version"
      VERSION="$2"
      shift 2
      ;;
    --prefix)
      [ $# -ge 2 ] || die "missing value for --prefix"
      PREFIX="$2"
      PREFIX_SET=1
      shift 2
      ;;
    --no-service)
      NO_SERVICE=1
      shift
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

# --- platform ------------------------------------------------------------------
os=$(uname -s 2>/dev/null || echo unknown)
arch=$(uname -m 2>/dev/null || echo unknown)
case "$os" in
  Linux) ;;
  *)
    [ "$DRY_RUN" = 1 ] || die "only Linux is supported by this installer (found $os); use the Docker image or build from source"
    ;;
esac
case "$arch" in
  x86_64|amd64) target="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) target="aarch64-unknown-linux-musl" ;;
  armv7l|armv7) target="armv7-unknown-linux-musleabihf" ;;
  armv6l|armv6) target="arm-unknown-linux-musleabihf" ;;
  *)
    die "unsupported architecture: $arch"
    ;;
esac

have curl || die "curl is required"
have tar || die "tar is required"
have sha256sum || die "sha256sum is required (coreutils)"

root=0
[ "$(id -u)" = 0 ] && root=1
if [ "$root" = 0 ] && [ "$PREFIX_SET" = 0 ]; then
  die "run with sudo for a system install, or pass --prefix \"\$HOME/.local\" for a user install"
fi

# --- version -------------------------------------------------------------------
if [ -z "$VERSION" ]; then
  json=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest") || json=""
  VERSION=$(printf '%s' "$json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
  if [ -z "$VERSION" ]; then
    [ "$DRY_RUN" = 1 ] || die "could not determine the latest release; pass --version vX.Y.Z"
    VERSION="latest"
  fi
fi
case "$VERSION" in
  v*) ;;
  *) VERSION="v$VERSION" ;;
esac
number=${VERSION#v}
name="ferrous-${number}-${target}.tar.gz"
url="${RELEASES}/${VERSION}/${name}"

# --- paths ---------------------------------------------------------------------
if [ "$PREFIX" = "/usr/local" ]; then
  bin_dir="/usr/local/bin"
  share_dir="/usr/share/ferrous"
  config_dir="/etc/ferrous"
  state_dir="/var/lib/ferrous"
else
  bin_dir="$PREFIX/bin"
  share_dir="$PREFIX/share/ferrous"
  config_dir="$PREFIX/etc/ferrous"
  state_dir="$PREFIX/var/lib/ferrous"
fi
config_file="$config_dir/ferrous.toml"
ui_dir="$share_dir/ui"

service=0
if [ "$root" = 1 ] && [ "$NO_SERVICE" = 0 ] && [ -d /run/systemd/system ] && [ "$PREFIX" = "/usr/local" ]; then
  service=1
fi

echo "Ferrous installer"
echo "  version:  $VERSION"
echo "  target:   $target"
echo "  binary:   $bin_dir/ferrous"
echo "  ui:       $ui_dir"
echo "  config:   $config_file"
echo "  state:    $state_dir"
echo "  service:  $([ "$service" = 1 ] && echo systemd || echo none)"

if [ "$DRY_RUN" = 1 ]; then
  echo "  download: $url"
  echo "Dry run: nothing was changed."
  exit 0
fi

# --- download & verify ---------------------------------------------------------
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ferrous-install.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "==> downloading $name"
curl -fsSL "$url" -o "$tmp/$name" || die "download failed: $url"
curl -fsSL "${RELEASES}/${VERSION}/SHA256SUMS" -o "$tmp/SHA256SUMS" ||
  die "could not download SHA256SUMS"
# Match the exact filename: an empty pipe would make `sha256sum -c -` succeed.
(cd "$tmp" && awk -v n="$name" '$2 == n' SHA256SUMS > verify.sum &&
  [ -s verify.sum ] && sha256sum -c verify.sum >/dev/null) ||
  die "checksum verification failed for $name"

mkdir -p "$tmp/unpacked"
tar -C "$tmp/unpacked" -xzf "$tmp/$name"
[ -x "$tmp/unpacked/ferrous" ] || die "archive has no ferrous binary"
[ -f "$tmp/unpacked/ui/index.html" ] || die "archive has no admin UI (ui/index.html)"

# --- system user ---------------------------------------------------------------
if [ "$service" = 1 ] || [ "$root" = 1 ]; then
  if ! id ferrous >/dev/null 2>&1; then
    if have useradd; then
      if ! getent group ferrous >/dev/null 2>&1 && have groupadd; then
        groupadd --system ferrous || die "could not create the ferrous group"
      fi
      if getent group ferrous >/dev/null 2>&1; then
        useradd --system --gid ferrous --home-dir "$state_dir" --shell /usr/sbin/nologin ferrous ||
          die "could not create the ferrous user"
      else
        useradd --system --home-dir "$state_dir" --shell /usr/sbin/nologin ferrous ||
          die "could not create the ferrous user"
      fi
    elif have adduser; then
      adduser -S -D -H -h "$state_dir" -s /sbin/nologin ferrous ||
        die "could not create the ferrous user"
    else
      echo "install.sh: warning: neither useradd nor adduser found; the service needs a ferrous user" >&2
    fi
  fi
fi

rm -rf "$ui_dir"
mkdir -p "$bin_dir" "$ui_dir" "$config_dir" "$state_dir"

cp "$tmp/unpacked/ferrous" "$bin_dir/ferrous"
chmod 0755 "$bin_dir/ferrous"
cp -R "$tmp/unpacked/ui/." "$ui_dir/"
# The service user must be able to traverse the share dir and read the UI,
# even when the installer runs under a restrictive umask.
chmod 0755 "$share_dir" "$ui_dir"
chmod -R a+rX "$ui_dir"
if [ -f "$tmp/unpacked/update.sh" ]; then
  cp "$tmp/unpacked/update.sh" "$bin_dir/ferrous-update"
  chmod 0755 "$bin_dir/ferrous-update"
fi

# State holds the SQLite DBs (users, sessions, WireGuard keys, query log):
# private to the service user, never world-readable.
chmod 0700 "$state_dir"
if id ferrous >/dev/null 2>&1; then
  chown -R ferrous:ferrous "$state_dir" 2>/dev/null || true
fi

if [ ! -f "$config_file" ]; then
  cat >"$config_file" <<EOF
# Written by the Ferrous installer. Port 53 needs the service's
# CAP_NET_BIND_SERVICE (installed unit) or root.
listen = ["0.0.0.0:53"]
upstream = ["1.1.1.1:53", "9.9.9.9:53"]
default_lists = true
state_db = "${state_dir}/state.db"
query_log = "${state_dir}/queries.db"
ui_dir = "${ui_dir}"

# The admin API/UI is loopback-only until an account exists. Create one with
#   sudo ferrous users add --state-db ${state_dir}/state.db --username admin
# then restart the service (systemctl restart ferrous) so the already-running
# API stops serving in open mode and requires login.
#
# Keep the admin UI on loopback (use an SSH tunnel) or put it behind an HTTPS
# reverse proxy; set api_cookie_secure = true when served over HTTPS. Exposing
# api_listen on a LAN address is opt-in and needs a user account or api_token.
api_listen = "127.0.0.1:5301"
# api_cookie_secure = true
EOF
  echo "==> wrote starter config $config_file"
else
  echo "==> keeping existing config $config_file"
fi
if [ "$root" = 1 ]; then
  chmod 0750 "$config_dir" 2>/dev/null || true
  chown root:ferrous "$config_dir" 2>/dev/null || true
  if chown root:ferrous "$config_file" 2>/dev/null; then
    chmod 0640 "$config_file" 2>/dev/null || true
  else
    chmod 0600 "$config_file" 2>/dev/null || true
    echo "install.sh: warning: could not set $config_file to root:ferrous; left it 0600 (service may not be able to read it)" >&2
  fi
else
  chmod 0600 "$config_file" 2>/dev/null || true
fi

# --- service -------------------------------------------------------------------
if [ "$service" = 1 ]; then
  unit=/etc/systemd/system/ferrous.service
  if [ -f "$tmp/unpacked/ferrous.service" ]; then
    cp "$tmp/unpacked/ferrous.service" "$unit"
  else
    cat >"$unit" <<'EOF'
[Unit]
Description=Ferrous DNS filter
Documentation=https://github.com/bitsoven/Ferrous
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ferrous
Group=ferrous
ExecStart=/usr/local/bin/ferrous --config /etc/ferrous/ferrous.toml
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
UMask=0077
StateDirectory=ferrous
StateDirectoryMode=0700
ReadWritePaths=/var/lib/ferrous
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
  fi
  systemctl daemon-reload
  systemctl enable ferrous >/dev/null 2>&1 || true
  if systemctl restart ferrous; then
    echo "==> ferrous service started"
  else
    echo "install.sh: warning: service failed to start; check: journalctl -u ferrous -n 30" >&2
  fi
fi

# Create the account as the service user: a root-owned state.db is not writable
# by the unprivileged service.
if [ "$service" = 1 ] && id ferrous >/dev/null 2>&1; then
  add_user_cmd="sudo -u ferrous $bin_dir/ferrous users add --state-db ${state_dir}/state.db --username admin"
else
  add_user_cmd="$bin_dir/ferrous users add --state-db ${state_dir}/state.db --username admin"
fi
if [ "$bin_dir" = "/usr/local/bin" ]; then
  update_cmd="sudo ferrous-update"
else
  update_cmd="$bin_dir/ferrous-update"
fi
if [ "$service" = 1 ]; then
  restart_cmd="sudo systemctl restart ferrous"
else
  restart_cmd="restart the ferrous process"
fi
if [ "$root" = 1 ]; then
  config_perm_hint="keep $config_file root:ferrous 0640"
else
  config_perm_hint="keep $config_file mode 0600"
fi

cat <<EOF

Ferrous $VERSION installed.

Next steps:
  1. Create the admin account:
       $add_user_cmd
     Then restart so the running API stops using open mode and requires login:
       $restart_cmd
  2. Use the UI (keep it on loopback or behind an HTTPS reverse proxy):
       - loopback: ssh -L 5301:127.0.0.1:5301 <host>, then open http://127.0.0.1:5301/
       - remote: expose it only via an HTTPS reverse proxy and set
         api_cookie_secure = true in $config_file
       - plain LAN HTTP is opt-in: change api_listen to "0.0.0.0:5301" and
         restart (login is required; $config_perm_hint)
  3. Point your devices/router at this host on port 53.
  4. Update later (binary + UI, checks GitHub first):
       $bin_dir/ferrous-update --check    # report installed vs latest
       $update_cmd

EOF
