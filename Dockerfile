# syntax=docker/dockerfile:1.7

# Carrack and Carrack Cloud as distroless images. Rust runs on the build machine and cross-compiles for the target
# platform, so a multi-platform build needs no emulation:
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t carrack .
#   docker buildx build --platform linux/amd64,linux/arm64 --target carrack-cloud -t carrack-cloud .
#   docker buildx build --platform linux/amd64,linux/arm64 --target binaries --output dist .
#   docker buildx build --target binaries-musl --output dist .    # static binaries for both architectures

# Base images are pinned by digest; Dependabot moves the pins.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS chef
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev clang \
    && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH
WORKDIR /src
# The toolchain comes from rust-toolchain.toml, the same pin as development and CI, through a pinned and
# checksummed rustup. cargo-auditable records the dependency tree in each binary, so image scanners (Trivy, Grype)
# and `cargo audit bin` see the Rust crates a release contains.
COPY rust-toolchain.toml ./
ARG RUSTUP_VERSION=1.29.3
RUN <<'SH'
set -eu
case "$(uname -m)" in
  x86_64) sha=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;;
  aarch64) sha=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;;
  *) echo "unsupported build machine: $(uname -m)" >&2; exit 1 ;;
esac
curl -sSfo /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$(uname -m)-unknown-linux-gnu/rustup-init"
echo "$sha  /tmp/rustup-init" | sha256sum -c -
chmod +x /tmp/rustup-init
/tmp/rustup-init -y --profile minimal --default-toolchain none
rm /tmp/rustup-init
rustup toolchain install
cargo install cargo-chef --locked --version 0.1.73
cargo install cargo-auditable --locked --version 0.7.8
SH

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
RUN cargo chef cook --release --locked --recipe-path recipe.json -p carrack-server -p carrack-cloud
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo auditable build --release --locked -p carrack-server -p carrack-cloud \
    && mkdir -p /out /data \
    && cp "target/$(cat /target-triple)/release/carrack" "target/$(cat /target-triple)/release/carrack-cloud" /out/

# The binaries alone, for release archives.
FROM scratch AS binaries
COPY --from=build /out/ /

# Static musl binaries for amd64 and arm64, linked by Zig, which brings musl for every target. The ziglang wheel
# is checked against its x86_64 and aarch64 hashes from PyPI.
FROM chef AS musl
RUN apt-get update && apt-get install -y --no-install-recommends python3-pip && rm -rf /var/lib/apt/lists/* \
    && printf '%s\n' 'ziglang==0.13.0 \' \
        '--hash=sha256:3ce0c9f16547e5d61b32e0d226926e9a2552ef4b91fccf7ab5ea1a623a77824b \' \
        '--hash=sha256:5714a4d46f9246ba6180a0930e23df2bc8bc26e62b5fe0dc798b4afca1903308' > /tmp/zig.txt \
    && pip3 install --no-cache-dir --break-system-packages --require-hashes -r /tmp/zig.txt \
    && cargo install cargo-zigbuild --locked --version 0.24.1 \
    && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --zigbuild --recipe-path recipe.json -p carrack-server -p carrack-cloud \
    --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo zigbuild --release --locked -p carrack-server -p carrack-cloud \
        --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl \
    && for triple in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do \
        mkdir -p "/out/$triple" && cp "target/$triple/release/carrack" "target/$triple/release/carrack-cloud" "/out/$triple/"; \
    done

FROM scratch AS binaries-musl
COPY --from=musl /out/ /

# Carrack Cloud keeps its state in Postgres (CARRACK_CLOUD_DATABASE_URL), so it needs no volume.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS carrack-cloud
LABEL org.opencontainers.image.source=https://github.com/willothy/carrack \
      org.opencontainers.image.description="Carrack Cloud: accounts, sign-in, and the tenant registry for Carrack" \
      org.opencontainers.image.licenses=Apache-2.0
COPY --from=build /out/carrack-cloud /usr/local/bin/carrack-cloud
ENV CARRACK_CLOUD_LISTEN=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/carrack-cloud"]

# The default target, last so that a plain `docker build .` builds it.

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS carrack
LABEL org.opencontainers.image.source=https://github.com/willothy/carrack \
      org.opencontainers.image.description="Carrack: a package and container registry on object storage" \
      org.opencontainers.image.licenses=Apache-2.0
COPY --from=build /out/carrack /usr/local/bin/carrack
COPY --from=build --chown=65532:65532 /data /data
ENV CARRACK_DATA_DIR=/data \
    CARRACK_LISTEN=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/carrack"]
