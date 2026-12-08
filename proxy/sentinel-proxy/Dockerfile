# Build from repository root:
#   docker build -f proxy/sentinel-proxy/Dockerfile -t narioinc89/sentinel-proxy:2.5.0 .
FROM rust:1.86-bookworm AS builder

WORKDIR /build

# Copy protobuf source of truth and crate manifests
COPY src/Platform.Authz.Contracts/Protos/authz.proto ./proxy/sentinel-proxy/proto/authz.proto
COPY proxy/sentinel-proxy/Cargo.toml ./proxy/sentinel-proxy/Cargo.toml
COPY proxy/sentinel-proxy/build.rs ./proxy/sentinel-proxy/build.rs
COPY proxy/sentinel-proxy/src ./proxy/sentinel-proxy/src

WORKDIR /build/proxy/sentinel-proxy
RUN cargo build --release --locked 2>/dev/null || cargo build --release

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /build/proxy/sentinel-proxy/target/release/sentinel-proxy /usr/local/bin/sentinel-proxy

EXPOSE 8000 9090

ENTRYPOINT ["/usr/local/bin/sentinel-proxy"]
CMD ["serve", "-c", "/etc/sentinel/proxy.yaml"]
