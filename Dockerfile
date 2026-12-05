# syntax=docker/dockerfile:1
#
# nectere-server with its web app, in one image.
#
#   docker run -p 8799:8799 -v nectere:/data ghcr.io/collinjackson/nectere
#
# The first start prints the owner token (`docker logs`). State lives in the /data volume.

ARG RUST_VERSION=1.100
ARG FLUTTER_VERSION=3.50.1
ARG WASM_BINDGEN_VERSION=0.2.130

# 1. The web app. WebAssembly and JavaScript are the same on every platform, so this stage runs
#    once, on the build machine's own architecture.
FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-bookworm AS web
ARG FLUTTER_VERSION
ARG WASM_BINDGEN_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm unzip xz-utils nodejs npm \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch ${FLUTTER_VERSION} https://github.com/flutter/flutter.git /opt/flutter \
    && /opt/flutter/bin/flutter --disable-analytics >/dev/null \
    && /opt/flutter/bin/flutter precache --web
RUN rustup target add wasm32-unknown-unknown
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    cargo install --locked wasm-bindgen-cli --version ${WASM_BINDGEN_VERSION}
ENV PATH=/opt/flutter/bin:$PATH \
    CC_wasm32_unknown_unknown=clang \
    AR_wasm32_unknown_unknown=llvm-ar
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crypto crypto
COPY crypto-wasm crypto-wasm
COPY client client
COPY server server
COPY app app
COPY tools/build_web.sh tools/build_web.sh
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target \
    ./tools/build_web.sh

# 2. The server, cross-compiled for the target platform (no emulation).
FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-bookworm AS server
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-gnu > /target; gcc=gcc-x86-64-linux-gnu ;; \
      arm64) echo aarch64-unknown-linux-gnu > /target; gcc=gcc-aarch64-linux-gnu ;; \
      *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && apt-get update && apt-get install -y --no-install-recommends "$gcc" libc6-dev-"$TARGETARCH"-cross \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add "$(cat /target)"
ENV CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crypto crypto
COPY crypto-wasm crypto-wasm
COPY client client
COPY server server
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release -p nectere-server --target "$(cat /target)" \
    && cp "target/$(cat /target)/release/nectere-server" /nectere-server

# 3. The runtime: the server, the web app, and a two-line entrypoint.
FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --user-group --home-dir /data nectere \
    && mkdir /data && chown nectere:nectere /data
COPY --from=server /nectere-server /app/nectere-server
COPY --from=web /src/app/build/web /app/web
COPY LICENSE /app/LICENSE
COPY deploy/entrypoint.sh /app/entrypoint.sh
# The entrypoint starts as root only to give /data to `nectere` (hosts like Fly.io mount volumes
# owned by root), then drops root before the server runs.
ENV BIND=0.0.0.0 \
    PORT=8799 \
    NECTERE_DATA=/data/server.db \
    NECTERE_WEB_DIR=/app/web
VOLUME /data
EXPOSE 8799
ENTRYPOINT ["/app/entrypoint.sh"]
