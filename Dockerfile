# builds the standalone homebeat server from source. the container is the
# plain debian the builder targets, so no cross-compile is needed.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release -p homebeat-server

FROM debian:bookworm-slim
COPY --from=build /src/target/release/homebeat-server /usr/local/bin/homebeat-server
VOLUME /data
ENV HOMEBEAT_DB=/data/homebeat.db
EXPOSE 8787
ENTRYPOINT ["homebeat-server"]
