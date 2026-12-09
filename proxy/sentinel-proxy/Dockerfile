# syntax=docker/dockerfile:1.7
# Multi-arch build from repository root:
#   docker buildx build --platform linux/amd64,linux/arm64 \
#     -f proxy/sentinel-proxy/Dockerfile -t narioinc89/sentinel-proxy:2.5.0 --push .
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS builder
ARG BUILDARCH
ARG TARGETARCH

WORKDIR /build

# Install aarch64 cross-linker only when cross-compiling arm64 on an amd64 host
RUN set -e && \
    if [ "$TARGETARCH" = "arm64" ] && [ "$BUILDARCH" = "amd64" ]; then \
      apt-get update && apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross && \
      rm -rf /var/lib/apt/lists/* && \
      rustup target add aarch64-unknown-linux-gnu; \
    elif [ "$TARGETARCH" = "amd64" ] && [ "$BUILDARCH" = "arm64" ]; then \
      apt-get update && apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu libc6-dev-amd64-cross && \
      rm -rf /var/lib/apt/lists/* && \
      rustup target add x86_64-unknown-linux-gnu; \
    fi

# Copy protobuf source of truth and crate manifests (including Cargo.lock for reproducible builds)
COPY src/Platform.Authz.Contracts/Protos/authz.proto ./proxy/sentinel-proxy/proto/authz.proto
COPY proxy/sentinel-proxy/Cargo.toml ./proxy/sentinel-proxy/Cargo.toml
COPY proxy/sentinel-proxy/Cargo.lock ./proxy/sentinel-proxy/Cargo.lock
COPY proxy/sentinel-proxy/build.rs ./proxy/sentinel-proxy/build.rs
COPY proxy/sentinel-proxy/src ./proxy/sentinel-proxy/src

WORKDIR /build/proxy/sentinel-proxy
RUN --mount=type=cache,id=cargo-${TARGETARCH},target=/usr/local/cargo/registry,sharing=locked \
    set -e && \
    if [ "$TARGETARCH" = "arm64" ] && [ "$BUILDARCH" = "amd64" ]; then \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
      CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
      cargo build --release --locked --target aarch64-unknown-linux-gnu && \
      cp target/aarch64-unknown-linux-gnu/release/sentinel-proxy /tmp/sentinel-proxy; \
    elif [ "$TARGETARCH" = "amd64" ] && [ "$BUILDARCH" = "arm64" ]; then \
      CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
      CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
      cargo build --release --locked --target x86_64-unknown-linux-gnu && \
      cp target/x86_64-unknown-linux-gnu/release/sentinel-proxy /tmp/sentinel-proxy; \
    else \
      cargo build --release --locked && \
      cp target/release/sentinel-proxy /tmp/sentinel-proxy; \
    fi

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /tmp/sentinel-proxy /usr/local/bin/sentinel-proxy
USER 65532:65532

EXPOSE 8000 9090

ENTRYPOINT ["/usr/local/bin/sentinel-proxy"]
CMD ["serve", "-c", "/etc/sentinel/proxy.yaml"]
