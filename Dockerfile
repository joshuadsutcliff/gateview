# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM rust:1-bookworm AS builder

ARG BUILDARCH
ARG TARGETARCH

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates/pf-core/Cargo.toml crates/pf-core/Cargo.toml
COPY crates/gateview-server/Cargo.toml crates/gateview-server/Cargo.toml
COPY crates/ crates/
COPY web/ web/
COPY fixtures/ fixtures/

# Build natively when host == target; cross-compile natively on $BUILDPLATFORM when
# targeting a foreign arch (e.g. linux/amd64 from Apple Silicon or linux/arm64 for Pi 5)
# so gcc/cc-rs (ring, rusqlite) never hits QEMU user-mode SIGSEGV or 10x emulation slowdown.
RUN set -eux; \
    if [ -z "${TARGETARCH:-}" ] || [ "${BUILDARCH:-}" = "${TARGETARCH}" ]; then \
        cargo build --release --locked --bin gateview-server; \
        cp /build/target/release/gateview-server /build/gateview-server; \
        strip /build/gateview-server; \
    elif [ "${TARGETARCH}" = "amd64" ]; then \
        apt-get update && apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu libc6-dev-amd64-cross && rm -rf /var/lib/apt/lists/*; \
        rustup target add x86_64-unknown-linux-gnu; \
        CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
        AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar \
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
        cargo build --release --locked --target x86_64-unknown-linux-gnu --bin gateview-server; \
        cp /build/target/x86_64-unknown-linux-gnu/release/gateview-server /build/gateview-server; \
        x86_64-linux-gnu-strip /build/gateview-server; \
    elif [ "${TARGETARCH}" = "arm64" ]; then \
        apt-get update && apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross && rm -rf /var/lib/apt/lists/*; \
        rustup target add aarch64-unknown-linux-gnu; \
        CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
        AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
        cargo build --release --locked --target aarch64-unknown-linux-gnu --bin gateview-server; \
        cp /build/target/aarch64-unknown-linux-gnu/release/gateview-server /build/gateview-server; \
        aarch64-linux-gnu-strip /build/gateview-server; \
    else \
        echo "Unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1; \
    fi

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

COPY --from=builder /build/gateview-server /usr/local/bin/gateview-server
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
