# builds the standalone homebeat server from source. the container is the
# plain debian the builder targets, so no cross-compile is needed.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
# the release public key, the same one release.yml bakes into the agents. a
# server with it mirrors signed releases into its own update feed; public
# by design, signatures are the gate
ARG HOMEBEAT_UPDATE_PUBKEY=c9df66489bd0e4f8a9483e4cb98a528cef91d6e6a2bd71f2c1bb7c80cf5650f1
RUN cargo build --release -p homebeat-server

FROM debian:bookworm-slim
COPY --from=build /src/target/release/homebeat-server /usr/local/bin/homebeat-server
VOLUME /data
ENV HOMEBEAT_DB=/data/homebeat.db
EXPOSE 8787
ENTRYPOINT ["homebeat-server"]
