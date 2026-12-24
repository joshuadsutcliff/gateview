# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates/pf-core/Cargo.toml crates/pf-core/Cargo.toml
COPY crates/gateview-server/Cargo.toml crates/gateview-server/Cargo.toml
COPY crates/ crates/
COPY web/ web/
COPY fixtures/ fixtures/

RUN cargo build --release --locked --bin gateview-server \
    && strip /build/target/release/gateview-server

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git curl openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 gateview \
    && useradd --uid 10001 --gid 10001 --home-dir /home/gateview --create-home --shell /usr/sbin/nologin gateview \
    && mkdir -p /data /gitops /home/gateview/.config/gateview \
    && chown -R 10001:10001 /data /gitops /home/gateview \
    && chmod 0750 /data /gitops \
    && chmod 0700 /home/gateview/.config/gateview

COPY --from=builder /build/target/release/gateview-server /usr/local/bin/gateview-server
RUN ln -s /usr/local/bin/gateview-server /usr/local/bin/gateview

USER 10001:10001
WORKDIR /data

ENV HOME=/home/gateview \
    GATEVIEW_NO_BROWSER=1 \
    GATEVIEW_BIND=0.0.0.0:8787 \
    GATEVIEW_DATA_DIR=/data \
    GATEVIEW_GITOPS_DIR=/gitops \
    TMPDIR=/tmp \
    SQLITE_TMPDIR=/tmp

EXPOSE 8787
VOLUME ["/data", "/gitops"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8787/api/health || exit 1

ENTRYPOINT ["/usr/local/bin/gateview-server"]
