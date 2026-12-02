# syntax=docker/dockerfile:1
# Imagem do painel e do proxy do cais (docker compose: `cais serve` e `cais proxy`).
# A versão do Rust acompanha o rust-toolchain.toml.
FROM rust:1.100.1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY templates ./templates
COPY web/dist ./web/dist
# Registry e target ficam em cache entre builds: um deploy só recompila o que mudou. O binário
# sai do target dentro do mesmo RUN, porque o cache mount não entra na camada.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked && cp target/release/cais /usr/local/bin/cais

FROM docker:29-cli AS docker-cli

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
COPY --from=builder /usr/local/bin/cais /usr/local/bin/cais
RUN cais --help >/dev/null \
    && docker --version \
    && docker compose version \
    && docker buildx version
WORKDIR /opt/cais/data
ENTRYPOINT ["/usr/local/bin/cais"]
CMD ["serve"]
