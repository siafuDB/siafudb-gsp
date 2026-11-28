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
RUN cargo build --release --locked -p gsp-relay --bin gsp-relay \
    # An empty directory to copy into the runtime image with the right owner:
    # the runtime image has no shell to create it.
    && mkdir /data

# distroless/cc: glibc and libgcc, no shell, no package manager. `nonroot` is
# uid and gid 65532.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /src/target/release/gsp-relay /usr/local/bin/gsp-relay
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
