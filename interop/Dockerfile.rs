# wormhole-rs built from this checkout (context is the repo root).
FROM rust:1.100-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY build.rs ./
COPY src ./src
RUN cargo build --release --locked && cp target/release/wormhole-rs /wormhole-rs
FROM debian:bookworm-slim
COPY --from=build /wormhole-rs /usr/local/bin/wormhole-rs
WORKDIR /work
CMD ["sleep", "infinity"]
