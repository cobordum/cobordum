# syntax=docker/dockerfile:1.7
# Single unified multi-stage static-distroless build (zero Nginx, zero libc6/libssl3 CVEs, zero shell).
# Compiles static musl binaries natively on linux/amd64 and linux/arm64 into gcr.io/distroless/static-debian13:nonroot.

ARG RUST_IMAGE=rust:1.100.1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32
ARG DISTROLESS_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

FROM ${RUST_IMAGE} AS builder
ARG TARGETARCH
WORKDIR /src

RUN apk add --no-cache musl-dev gcc linux-headers

# Deliberately omit rust-toolchain.toml so the minimal official rust image never downloads clippy/rustfmt
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY api ./api
COPY crates ./crates

RUN --mount=type=cache,id=cargo-registry-cache,target=/usr/local/cargo/registry/cache,sharing=locked \
    --mount=type=cache,id=cargo-registry-index,target=/usr/local/cargo/registry/index,sharing=locked \
    --mount=type=cache,id=cargo-git-db,target=/usr/local/cargo/git/db,sharing=locked \
    --mount=type=cache,id=cargo-target-musl-${TARGETARCH},target=/src/target,sharing=locked \
    set -eux; \
    MUSL_TARGET="$(rustc -vV | awk '/^host:/ {print $2}')"; \
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-Wl,-z,stack-size=2097152"; \
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-Wl,-z,stack-size=2097152"; \
    cargo build --release --locked --target "${MUSL_TARGET}" --bin cobordum --bin cobordum-daemon; \
    mkdir -p /out /data; \
    cp "/src/target/${MUSL_TARGET}/release/cobordum" /out/cobordum; \
    cp "/src/target/${MUSL_TARGET}/release/cobordum-daemon" /out/cobordum-daemon

FROM ${DISTROLESS_IMAGE} AS runtime
ARG OCI_VERSION=0.1.0
ARG OCI_REVISION=unknown
ARG OCI_CREATED=unknown
ARG OCI_SOURCE=https://github.com/cobordum/cobordum

LABEL org.opencontainers.image.title="cobordum" \
      org.opencontainers.image.description="Hexagonal Rust managed AI agent platform (unified control plane + outbound PQC daemon)" \
      org.opencontainers.image.url="${OCI_SOURCE}" \
      org.opencontainers.image.source="${OCI_SOURCE}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Cobordum" \
      org.opencontainers.image.version="${OCI_VERSION}" \
      org.opencontainers.image.revision="${OCI_REVISION}" \
      org.opencontainers.image.created="${OCI_CREATED}"

WORKDIR /data
COPY --from=builder --chown=65532:65532 /data /data
COPY --from=builder --chmod=0555 /out/cobordum /usr/local/bin/cobordum
COPY --from=builder --chmod=0555 /out/cobordum-daemon /usr/local/bin/cobordum-daemon

EXPOSE 8000 9090
USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/cobordum"]
CMD ["serve"]
