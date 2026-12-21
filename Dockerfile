# syntax=docker/dockerfile:1.7
# Single unified multi-stage distroless build (zero Nginx, ripgrep, or chroot-sandbox sidecars).
# Builder is digest-pinned to Debian 12 (bookworm, glibc 2.36) to match gcr.io/distroless/cc-debian12:nonroot.

ARG RUST_IMAGE=rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
ARG DISTROLESS_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

FROM ${RUST_IMAGE} AS builder
ARG TARGETARCH
WORKDIR /src

# Deliberately omit rust-toolchain.toml so the minimal official rust image never downloads clippy/rustfmt
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY api ./api
COPY crates ./crates

RUN --mount=type=cache,id=cargo-registry-cache,target=/usr/local/cargo/registry/cache,sharing=locked \
    --mount=type=cache,id=cargo-registry-index,target=/usr/local/cargo/registry/index,sharing=locked \
    --mount=type=cache,id=cargo-git-db,target=/usr/local/cargo/git/db,sharing=locked \
    --mount=type=cache,id=cargo-target-${TARGETARCH},target=/src/target,sharing=locked \
    cargo build --release --locked --bin cobordum --bin cobordum-daemon \
    && mkdir -p /out /data \
    && cp /src/target/release/cobordum /out/cobordum \
    && cp /src/target/release/cobordum-daemon /out/cobordum-daemon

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
