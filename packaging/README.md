# Packaging Ferrous

Three ways to deploy the `ferrous` binary: systemd service, Docker image /
Compose, or a GitHub release tarball. Ferrous takes one TOML config via
`--config PATH` (start from `ferrous.example.toml`); nothing is baked into the
image.

Ports used when configured: DNS `53/udp` and `53/tcp`, admin API/UI `5301/tcp`,
WireGuard `51820/udp`.

## Install script

`install.sh` in the repository root does the systemd steps below in one pass:

```sh
curl -fsSL https://raw.githubusercontent.com/bitsoven/ferrous/main/install.sh | sudo sh
```

Prefer downloading the versioned `install.sh` (or the release tarball) from
[releases](https://github.com/bitsoven/ferrous/releases) and inspecting it before
running it as root; piping the moving `main` branch to `sudo sh` is a convenience
only. Releases publish SHA-256 checksums (`SHA256SUMS`) but are not signed yet.

It detects `x86_64`, `aarch64`, `armv7` or `armv6`, downloads the matching release
tarball, verifies it against `SHA256SUMS`, installs to `/usr/local/bin`,
`/usr/share/ferrous/ui` and `/etc/ferrous`, creates the `ferrous` system user
and starts the unit. Options (`--version`, `--prefix`, `--no-service`,
`--dry-run`) are listed by `sh install.sh --help`; with `curl | sh` pass them
after `sh -s --`. The starter config is only written when none exists, and
`api_listen` stays loopback until you change it.

Permissions are tightened even when an existing config is kept: root installs
leave the config `0640 root:ferrous` and the state dir `0700 ferrous:ferrous`
(UI files stay readable by the service), while non-root installs use `0600` for
the config and `0700` for the state dir. After starting the service, creating
the first admin user requires a restart (`sudo systemctl restart ferrous`) when
the already-running API was serving in open mode, so login is enforced.

## Updating

`update.sh` is installed as `ferrous-update` next to the binary. It asks the
GitHub API for the latest release, compares it with the installed binary's
version, and only then downloads the matching tarball and verifies `SHA256SUMS`.
It stages the new binary, admin UI, updater and unit on the same filesystem,
swaps them in by rename, restarts the systemd unit, and checks that
`ferrous --version` reports the target version. Any failure (staging/copy,
`systemctl restart`, version mismatch) rolls back the binary, UI, updater and
unit, reloads systemd, restarts the old service and exits non-zero. The config
and state databases are never touched.

```sh
ferrous-update --check          # report installed vs latest, change nothing (no sudo)
sudo ferrous-update             # install the latest release if it is newer
sudo ferrous-update --dry-run   # print what would be downloaded/installed
sudo ferrous-update --version v0.2.0
```

It can also run without a prior install (or on an old install that predates
`ferrous-update`):

```sh
curl -fsSL https://raw.githubusercontent.com/bitsoven/ferrous/main/update.sh | sudo sh
```

Prefer downloading `update.sh` from the matching versioned release tag (or using
the release tarball) over piping `main` to `sudo sh`; release checksums are
SHA-256 only and not signed yet.

`--prefix DIR` targets a user install; `--version` compares against a specific
tag instead of `releases/latest`. Downgrades are refused: an installed version
newer than the target just reports "nothing to do".

The admin UI uses the same check through `GET /api/update`: it asks GitHub
when the page loads, shows an "Update available" banner in the sidebar and an
update card on the Dashboard whenever the latest release is newer, and the
card's **Check for updates** button re-runs the check on demand. The API
returns `currentVersion`, `latestVersion`, `updateAvailable` and `releaseUrl`,
or `503` when GitHub cannot be reached.

## systemd (normal install)

The unit is `packaging/ferrous.service`. It runs as the unprivileged `ferrous`
user with only `CAP_NET_BIND_SERVICE` (for port 53), a read-only system, and
`/var/lib/ferrous` as the only writable path.

```sh
# 1. Binary (static musl build from a release tarball or `scripts/release.sh`)
sudo install -m 0755 ferrous /usr/local/bin/ferrous

# 2. Service user and directories
sudo useradd --system --no-create-home --home-dir /var/lib/ferrous --shell /usr/sbin/nologin ferrous
sudo install -d -o root -g ferrous -m 0750 /etc/ferrous
sudo install -d -o root -g root -m 0755 /usr/share/ferrous/ui
# StateDirectory=ferrous also creates /var/lib/ferrous (mode 0700) owned by
# ferrous at start; create it now if you want to inspect it before first start:
sudo install -d -o ferrous -g ferrous -m 0700 /var/lib/ferrous

# 3. UI assets (index.html, request.html, assets/) served by the API; keep
#    them readable by the unprivileged service user
sudo cp -r ui/dist/. /usr/share/ferrous/ui/
sudo chmod -R a+rX /usr/share/ferrous/ui

# 4. Config owned by root, readable by the service (it may hold api_token and
#    the WireGuard private_key)
sudo cp ferrous.example.toml /etc/ferrous/ferrous.toml
sudo chown root:ferrous /etc/ferrous/ferrous.toml
sudo chmod 0640 /etc/ferrous/ferrous.toml
```

Edit `/etc/ferrous/ferrous.toml` and set at least:

```toml
listen = ["0.0.0.0:53"]
upstream = ["1.1.1.1:53", "9.9.9.9:53"]
state_db = "/var/lib/ferrous/state.db"
query_log = "/var/lib/ferrous/queries.db"
api_listen = "127.0.0.1:5301"        # loopback; use SSH tunnel or HTTPS reverse proxy for remote access
# api_cookie_secure = true           # set behind an HTTPS reverse proxy
ui_dir = "/usr/share/ferrous/ui"     # the UI built in ui/dist, copied above
```

Keep the admin UI on loopback or behind an HTTPS reverse proxy. A non-loopback
`api_listen` requires a user account or `api_token`; plain LAN HTTP is opt-in
only. When the UI is served over HTTPS, set `api_cookie_secure = true` so the
session cookie is marked `Secure`.

Then:

```sh
sudo install -m 0644 packaging/ferrous.service /etc/systemd/system/ferrous.service
sudo systemctl daemon-reload
sudo systemctl enable --now ferrous
systemctl status ferrous
journalctl -u ferrous -f
```

Notes:

- After creating the first admin user while the service is running, run
  `sudo systemctl restart ferrous` so the already-running API leaves open mode
  and requires login.
- The unit sets `UMask=0077`, `StateDirectoryMode=0700`, `ProtectClock=yes` and
  `RestrictSUIDSGID=yes` in addition to the sandboxing below. State databases
  live in `/var/lib/ferrous` (`0700 ferrous:ferrous`), the config stays
  `0640 root:ferrous`, and UI files remain readable by the service. A non-root
  install keeps its config `0600`.
- `ProtectSystem=strict` makes everything read-only except `/var/lib/ferrous`
  (and the API/state dirs systemd itself allows). Keep `state_db` and
  `query_log` under `/var/lib/ferrous`, and do not point `ui_dir` or list files
  at `/home` (`ProtectHome=yes` hides it).
- WireGuard peers connect to UDP 51820, so open it on the firewall in addition
  to configuring `[wireguard] listen = "0.0.0.0:51820"` and the peer keys, e.g.
  `sudo ufw allow 51820/udp` or
  `sudo firewall-cmd --permanent --add-port=51820/udp && sudo firewall-cmd --reload`.
- DNS needs UDP and TCP 53 reachable from clients. The host must not already
  run another resolver on port 53.
- If another local resolver such as `systemd-resolved` owns port 53, disable
  its stub listener first or configure it to forward to Ferrous.
- On an SELinux-enforcing host, `restorecon -v /usr/local/bin/ferrous` may be
  needed so the unit can execute the binary from `/usr/local/bin`.

## Docker

`Dockerfile` is a multi-stage build: `rust:1-alpine` compiles a static musl
binary with `--release --locked` and strips it; `alpine:3` runs it as uid/gid
`10001` with only `ca-certificates` added. Config and state are not baked in:
mount the config at `/etc/ferrous/ferrous.toml` (read-only) and a volume at
`/data` for `state_db` / `query_log`.

The admin UI is shipped in the image: the builder copies the prebuilt `ui/dist`
from the repository (no `npm` runs in the image build) to
`/usr/share/ferrous/ui`. A mounted config enables it with:

```toml
ui_dir = "/usr/share/ferrous/ui"
```

The build context must include `ui/dist`; rebuild it in the repo first if you
changed the Svelte sources (`cd ui && npm ci && npm run build`). `.dockerignore`
therefore deliberately does **not** ignore `ui/dist` (Docker applies
`.dockerignore` to the dedicated `COPY ui/dist` as well).

```sh
docker build -t ferrous:local .
docker run --rm -p 53:5353/udp -p 53:5353/tcp -p 127.0.0.1:5301:5301/tcp -p 51820:51820/udp \
  -v "$PWD/ferrous.toml:/etc/ferrous/ferrous.toml:ro" \
  -v ferrous-data:/data \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  ferrous:local
```

Or edit `docker-compose.yml` (it uses `ghcr.io/bitsoven/ferrous:latest` as a
placeholder image; replace it with `ferrous:local` or your own registry tag),
create `ferrous.toml` (`cp ferrous.example.toml ferrous.toml`), create an admin
user, and run:

```sh
docker compose run --rm ferrous users add --state-db /data/state.db \
  --username admin --password-stdin   # or omit the flag to be prompted
docker compose up -d
docker compose logs -f ferrous
```

`docker-compose.yml` publishes the admin UI on host loopback
(`127.0.0.1:5301:5301`) by default. To expose it on the LAN, opt in by changing
the mapping to `"5301:5301/tcp"` and put it behind an HTTPS reverse proxy with
`api_cookie_secure = true` (or only on a trusted network with login/token
enforcement). If the container was started before the first user existed it ran
the API in open mode; restart it (`docker compose restart ferrous`) after
creating the user so login is required.

Example config paths inside the container (also in `docker-compose.yml`):

```toml
listen = ["0.0.0.0:5353"]                    # host 53 -> container 5353
state_db = "/data/state.db"
query_log = "/data/queries.db"
api_listen = "0.0.0.0:5301"                  # non-loopback bind requires a user account or api_token
api_token = "replace-with-a-long-random-token"
ui_dir = "/usr/share/ferrous/ui"
# api_cookie_secure = true                   # behind an HTTPS reverse proxy
```

Notes:

- The container listens on the unprivileged `5353`, so it runs as uid 10001
  with all capabilities dropped; host port 53 is mapped to it. Host port 53 may
  still be taken by `systemd-resolved` or another resolver — release it or
  change the host side of the mapping.
- If you prefer the container to bind 53 itself, run it as root (or grant
  `NET_BIND_SERVICE`) and change the mapping to `53:53`.
- The image builds for the host architecture of the Docker daemon (no
  multi-arch manifest is defined).
- The `HEALTHCHECK` probes the public
  `GET http://127.0.0.1:5301/api/auth/session` endpoint with busybox `wget`
  (no curl); it returns 200 without auth in both open and login modes and any
  non-zero wget result is unhealthy. There is no `--help` fallback, so the
  container expects the API to be enabled (`state_db` + `api_listen` in the
  mounted config). If the API is intentionally disabled the container reports
  unhealthy; override `--health-cmd` or Compose `healthcheck.test` in that case.
- Guardian quotas reset at local midnight. The image has no `tzdata`; mount
  `/etc/localtime:/etc/localtime:ro` from the host to use the host timezone.
- WireGuard needs UDP 51820 open on the host firewall.

## Release builds

`scripts/release.sh` builds static binaries for:

| Target | Devices |
| --- | --- |
| `x86_64-unknown-linux-musl` | x86-64 Linux |
| `aarch64-unknown-linux-musl` | Raspberry Pi 3/4/5, Zero 2 W (64-bit) |
| `armv7-unknown-linux-musleabihf` | Pi 2, Pi 3/4/5 and Zero 2 W on 32-bit OS |
| `arm-unknown-linux-musleabihf` | Pi Zero / Zero W and Pi 1 (ARMv6) |

```sh
scripts/release.sh --dry-run              # print plan, report missing prerequisites, exit 0
scripts/release.sh                        # build all four targets
scripts/release.sh --version 0.3.0        # override version (default: workspace Cargo.toml version)
```

The script prefers `cross` when it is on `PATH` (Docker-based, needs a running
Docker daemon). Otherwise it runs `cargo build --release --locked --target
<target>` and requires each rustup target plus a musl cross linker, found via
`CARGO_TARGET_<TRIPLE>_LINKER` (e.g. `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER`)
or on `PATH` as `x86_64-linux-musl-gcc` / `aarch64-linux-musl-gcc` /
`armv7-linux-musleabihf-gcc` (and common distro equivalents). If any target
prerequisite is missing, it fails before building anything. Binaries are
stripped with a target `*-strip` tool, `llvm-strip`, or Linux `strip` when one
is available (a warning is printed otherwise).

Output: `dist/ferrous-<version>-<target>.tar.gz` (contains `ferrous` at the
archive root, the prebuilt admin UI in `ui/`, `ferrous.service` and
`update.sh`) and `dist/SHA256SUMS`.

Pushing a `v*` tag runs `.github/workflows/release.yml`: a `verify` job rebuilds
the UI with Node 22 and checks it matches the committed `ui/dist` (clean
`git diff --exit-code -- ui/dist`), then runs `cargo fmt --check`, clippy and
`cargo test` like CI. In parallel a matrix job builds each target with
`houseabsolute/actions-rust-cross@v1.0.8` (pinned by commit SHA), strips it
and packages the tarball and checksum. The release job requires both `build` and
`verify`, so failing checks or a stale UI block publishing, and attaches all
four tarballs plus a combined `SHA256SUMS` to the GitHub release. Checksums are
SHA-256 only; releases are not signed yet.

Verify a download with:

```sh
sha256sum -c SHA256SUMS
tar -xzf ferrous-<version>-x86_64-unknown-linux-musl.tar.gz
./ferrous --help
```
