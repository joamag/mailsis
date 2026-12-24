FROM --platform=$BUILDPLATFORM node:26-bookworm-slim AS interface

WORKDIR /app/web/ui
COPY web/ui/package.json web/ui/package-lock.json ./
RUN npm ci
COPY web/ui ./
RUN npm run build

FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y \
    build-essential \
    pkg-config \
    cmake \
    clang \
    libclang-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .

RUN cargo build --all-targets --release --features mailsis-smtp/email-auth

FROM debian:bookworm-slim

EXPOSE 2525 1430 8080

ENV HOST=0.0.0.0
ENV WEB_HOST=0.0.0.0

RUN apt-get update && apt-get install -y \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 mailsis \
    && useradd --system --uid 10001 --gid mailsis --home-dir /nonexistent --shell /usr/sbin/nologin mailsis \
    && install -d -o mailsis -g mailsis /usr/local/bin/mailbox

COPY --from=builder /app/target/release/mailsis-imap /usr/local/bin/mailsis-imap
COPY --from=builder /app/target/release/mailsis-smtp /usr/local/bin/mailsis-smtp
COPY --from=builder /app/target/release/mailsis-web /usr/local/bin/mailsis-web
COPY --from=interface /app/web/ui/dist /usr/local/bin/web/ui/dist
COPY --from=builder /app/certs /usr/local/bin/certs

WORKDIR /usr/local/bin

USER mailsis

VOLUME /usr/local/bin/mailbox

CMD ["/usr/local/bin/mailsis-smtp"]
