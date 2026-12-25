FROM docker.io/library/rust:1-alpine AS build
RUN apk add --no-cache musl-dev gcc
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY panel ./panel
RUN cargo build --release --locked

FROM scratch
COPY --from=build /app/target/release/simona-server /usr/local/bin/simona-server
USER 65532:65532
VOLUME /var/lib/loader
WORKDIR /var/lib/loader
ENV LOADER_CONTAINER=1
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/simona-server"]
