# Build from the repository root:
#   docker build -t autocert .
FROM rust:1.94-bookworm AS build
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && printf 'fn main() {}\n' > src/main.rs \
    && printf '\n' > src/lib.rs \
    && cargo build --release --locked --bin autocert \
    && rm -rf src

COPY src ./src
RUN touch src/lib.rs src/main.rs \
    && cargo build --release --locked --bin autocert

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/autocert /usr/local/bin/autocert
COPY deploy/dns-hook.py /usr/local/bin/dns-hook
RUN chmod 755 /usr/local/bin/dns-hook
ENV STATE_DIR=/data \
    LISTEN=0.0.0.0:8080 \
    DNS_PROVIDER=exec \
    DNS_HOOK=/usr/local/bin/dns-hook
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/autocert"]
