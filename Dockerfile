# syntax=docker/dockerfile:1.7
FROM rust:1.98-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p gantry-server && \
    cp target/release/gantry /gantry && \
    mkdir -p /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /gantry /usr/local/bin/gantry
COPY --from=build --chown=65532:65532 /data /data
ENV GANTRY_DATA_DIR=/data \
    GANTRY_LISTEN=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/gantry"]
