# Copyright 2026 Datum Cloud, Inc.
#
# SPDX-License-Identifier: Apache-2.0

# Builds connect-cni (the CNI plugin) and connect-cnid (the node daemon) into
# one image. The DaemonSet runs connect-cnid from it and copies connect-cni
# onto the node's CNI binary directory.
#
# Both binaries are static (musl). The plugin runs on the host, or inside
# whatever container a meta-plugin such as Multus runs plugins in, so it
# must not depend on that environment's C library.

FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY rust-toolchain.toml ./
RUN rustup target add "$(uname -m)-unknown-linux-musl"
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN target="$(uname -m)-unknown-linux-musl" \
 && cargo build --release --locked --bins --target "$target" \
 && install -D -m 0755 "target/$target/release/connect-cni" /out/connect-cni \
 && install -D -m 0755 "target/$target/release/connect-cnid" /out/connect-cnid

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
LABEL org.opencontainers.image.source="https://github.com/datum-cloud/connect-cni" \
      org.opencontainers.image.description="CNI plugin and node daemon that attach workloads to a Datum Galactic VPC" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/connect-cni /out/connect-cnid /usr/local/bin/
COPY LICENSE NOTICE /usr/share/doc/connect-cni/
ENTRYPOINT ["/usr/local/bin/connect-cnid"]
