# syntax=docker/dockerfile:1.7
# Single unified multi-stage build replacing Omnara's 5 separate control-plane images + Nginx + ripgrep + chroot-sandbox.

FROM rust:1.86-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY api ./api
COPY crates ./crates
RUN cargo build --release --bin cobordum --bin cobordum-daemon

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
WORKDIR /app
COPY --from=builder /src/target/release/cobordum /usr/local/bin/cobordum
COPY --from=builder /src/target/release/cobordum-daemon /usr/local/bin/cobordum-daemon
EXPOSE 8000 9090
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cobordum"]
CMD ["serve"]
