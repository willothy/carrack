# syntax=docker/dockerfile:1.7

# Gantry and Gantry Cloud as distroless images. Rust runs on the build machine and cross-compiles for the target
# platform, so a multi-platform build needs no emulation:
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t gantry .
#   docker buildx build --platform linux/amd64,linux/arm64 --target gantry-cloud -t gantry-cloud .
#   docker buildx build --platform linux/amd64,linux/arm64 --target binaries --output dist .
#   docker buildx build --target binaries-musl --output dist .    # static binaries for both architectures

FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS chef
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev clang \
    && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH
WORKDIR /src
# The toolchain comes from rust-toolchain.toml, the same pin as development and CI.
COPY rust-toolchain.toml ./
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none \
    && rustup toolchain install \
    && cargo install cargo-chef --locked --version 0.1.73

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo chef prepare --recipe-path recipe.json

# Point cargo and the C toolchain (aws-lc, mimalloc, zstd, bindgen) at the target platform. Debian's cross
# compilers link against the same glibc as the distroless runtime (2.36).
FROM chef AS cross
ARG TARGETARCH
RUN <<'SH'
set -eu
case "$TARGETARCH" in
  amd64) triple=x86_64-unknown-linux-gnu gnu=x86_64-linux-gnu ;;
  arm64) triple=aarch64-unknown-linux-gnu gnu=aarch64-linux-gnu ;;
  *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;;
esac
if [ "$(dpkg --print-architecture)" != "$TARGETARCH" ]; then
  apt-get update
  apt-get install -y --no-install-recommends "gcc-$(echo "$gnu" | tr _ -)" "libc6-dev-$TARGETARCH-cross"
  rm -rf /var/lib/apt/lists/*
fi
rustup target add "$triple"
env=$(echo "$triple" | tr - _)
cat >> "$CARGO_HOME/config.toml" <<TOML
[build]
target = "$triple"
[target.$triple]
linker = "$gnu-gcc"
[env]
CC_$env = "$gnu-gcc"
AR_$env = "$gnu-ar"
TOML
echo "$triple" > /target-triple
SH

FROM cross AS build
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json -p gantry-server -p gantry-cloud
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -p gantry-server -p gantry-cloud \
    && mkdir -p /out /data \
    && cp "target/$(cat /target-triple)/release/gantry" "target/$(cat /target-triple)/release/gantry-cloud" /out/

# The binaries alone, for release archives.
FROM scratch AS binaries
COPY --from=build /out/ /

# Static musl binaries for amd64 and arm64, linked by Zig, which brings musl for every target.
FROM chef AS musl
RUN apt-get update && apt-get install -y --no-install-recommends python3-pip && rm -rf /var/lib/apt/lists/* \
    && pip3 install --no-cache-dir --break-system-packages ziglang==0.13.0 \
    && cargo install cargo-zigbuild --locked --version 0.24.1 \
    && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --zigbuild --recipe-path recipe.json -p gantry-server -p gantry-cloud \
    --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo zigbuild --release --locked -p gantry-server -p gantry-cloud \
        --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl \
    && for triple in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do \
        mkdir -p "/out/$triple" && cp "target/$triple/release/gantry" "target/$triple/release/gantry-cloud" "/out/$triple/"; \
    done

FROM scratch AS binaries-musl
COPY --from=musl /out/ /

# Gantry Cloud keeps its state in Postgres (GANTRY_CLOUD_DATABASE_URL), so it needs no volume.
FROM gcr.io/distroless/cc-debian12:nonroot AS gantry-cloud
LABEL org.opencontainers.image.source=https://github.com/willothy/gantry \
      org.opencontainers.image.description="Gantry Cloud: accounts, sign-in, and the tenant registry for Gantry" \
      org.opencontainers.image.licenses=Apache-2.0
COPY --from=build /out/gantry-cloud /usr/local/bin/gantry-cloud
ENV GANTRY_CLOUD_LISTEN=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/gantry-cloud"]

# The default target, last so that a plain `docker build .` builds it.

FROM gcr.io/distroless/cc-debian12:nonroot AS gantry
LABEL org.opencontainers.image.source=https://github.com/willothy/gantry \
      org.opencontainers.image.description="Gantry: a package and container registry on object storage" \
      org.opencontainers.image.licenses=Apache-2.0
COPY --from=build /out/gantry /usr/local/bin/gantry
COPY --from=build --chown=65532:65532 /data /data
ENV GANTRY_DATA_DIR=/data \
    GANTRY_LISTEN=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/gantry"]
