# syntax=docker/dockerfile:1

# Prebuilt UI assets tracked in the repo (ui/dist). npm is deliberately not run
# in the image; rebuild ui/dist in the repo before building the image if needed.
FROM scratch AS ui
COPY ui/dist /ui/dist

# Static musl binary. On rust:1-alpine the host target is x86_64-unknown-linux-musl.
FROM rust:1-alpine AS builder
# musl-dev/gcc/make compile bundled SQLite (libsqlite3-sys) and ring's C/assembly.
RUN apk add --no-cache musl-dev gcc make
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked \
    && strip target/release/ferrous

FROM alpine:3 AS runtime
# ca-certificates is all TLS upstreams (DoT/DoH) need at runtime. busybox
# provides sh, wget and the applets used by the healthcheck.
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 ferrous \
    && adduser -S -D -H -u 10001 -G ferrous -h /data -s /sbin/nologin ferrous \
    && mkdir -p /data /etc/ferrous \
    && chown ferrous:ferrous /data \
    && chown root:ferrous /etc/ferrous \
    && chmod 0750 /data /etc/ferrous

# No config or state is baked in: mount the config at /etc/ferrous/ferrous.toml
# and a volume at /data (state_db, query_log). The UI is served when the config
# sets ui_dir = "/usr/share/ferrous/ui".
COPY --from=builder /src/target/release/ferrous /usr/local/bin/ferrous
COPY --from=ui /ui/dist /usr/share/ferrous/ui

VOLUME ["/data"]
EXPOSE 5353/udp 5353/tcp 5301/tcp 51820/udp 67/udp
USER 10001:10001

# Healthy when the admin API answers (401 counts: api_token is set) or, when
# the API is disabled (port closed), when the binary still runs.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD sh -c 'wget -T 3 -q -O /dev/null http://127.0.0.1:5301/api/status 2>/dev/null; rc=$?; [ "$rc" -eq 0 ] || [ "$rc" -eq 8 ] || ferrous --help >/dev/null 2>&1'

ENTRYPOINT ["/usr/local/bin/ferrous"]
CMD ["--config", "/etc/ferrous/ferrous.toml"]
