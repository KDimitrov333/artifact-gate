# Stage 1: Rust builder on Debian 12 (Bookworm)
FROM rust:1-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/
COPY configs/ ./configs/

RUN cargo build --release --locked --bin artifact-gate

# Stage 2: Minimal hardened Distroless non-root runtime
FROM gcr.io/distroless/cc-debian12:nonroot

WORKDIR /app

COPY --from=builder /app/target/release/artifact-gate /usr/local/bin/artifact-gate
COPY --from=builder /app/configs /app/configs

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/artifact-gate"]
CMD ["--smoke-test"]
