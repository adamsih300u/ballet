# ---- build stage: static musl binary, no C runtime deps ---------------------
FROM rust:1-bookworm AS build
RUN rustup target add x86_64-unknown-linux-musl \
    && apt-get update && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# Copy manifests first so dependency compilation is cached across source edits.
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --target x86_64-unknown-linux-musl \
    && strip target/x86_64-unknown-linux-musl/release/ballet

# ---- runtime stage: tiny image, unprivileged user ---------------------------
FROM alpine:3.20
RUN addgroup -S ballet && adduser -S -G ballet ballet \
    && mkdir -p /data && chown ballet:ballet /data
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/ballet /usr/local/bin/ballet
USER ballet
# Ledger lives here; mount a volume so progress survives container recreation.
VOLUME ["/data"]
EXPOSE 8099
ENTRYPOINT ["ballet"]
# Default to a coordinator. The space (key/pattern) uses the binary's AA009926
# defaults unless overridden by compose or extra args. Set BALLET_ADMIN_TOKEN.
CMD ["serve", "--bind", "0.0.0.0:8099", "--state", "/data/ballet.state.json"]
