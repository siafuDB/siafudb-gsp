# Container image for the reference relay (crates/gsp-relay).
#
#   docker build -t gsp-relay .
#   docker run --rm -p 8787:8787 -v gsp-relay-data:/data gsp-relay
#
# The relay stores only ciphertext. It does not terminate TLS: put it behind
# a proxy that does. A relay reachable from the internet should set
# GSP_RELAY_REGISTRATION_TOKEN (pass it at run time, never bake it in).
# See crates/gsp-relay/README.md for every setting.
#
# Base images are pinned by digest. The tag is there for people to read.

FROM rust:1.100-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Link statically against musl, so the runtime image needs no C library and
# no other shared library. The relay has no C dependencies. The data
# directory is created here because the runtime image has no shell.
RUN target="$(uname -m)-unknown-linux-musl" \
    && rustup target add "$target" \
    && cargo build --release --locked -p gsp-relay --bin gsp-relay --target "$target" \
    && cp "target/$target/release/gsp-relay" /gsp-relay \
    && mkdir /data

# distroless/static: CA certificates, time zone data and a passwd file, and
# nothing else. No C library, no OpenSSL, no shell, no package manager.
# `nonroot` is uid and gid 65532.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /gsp-relay /usr/local/bin/gsp-relay
COPY --from=build --chown=65532:65532 /data /data

# Listen on every interface inside the container, and keep data in /data.
# Mount a volume there, or everything is lost with the container.
ENV GSP_RELAY_ADDR=0.0.0.0:8787 \
    GSP_RELAY_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8787
USER 65532:65532

# No HEALTHCHECK: the image has no shell or HTTP client to run one. Probe
# GET /healthz from the orchestrator instead.
ENTRYPOINT ["/usr/local/bin/gsp-relay"]
