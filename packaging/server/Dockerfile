# CScanner management server container image (DEVELOPMENT.md section 4, increment 13).
#
#   docker build -f packaging/server/Dockerfile --build-arg VERSION=1.0.0 -t cscanner-server:1.0.0 .
#
# Run it from the repository root so the build context has go.mod, cmd/ and internal/.
# The runtime image is distroless: a static Go binary needs no shell and no libc, and
# nothing in the image can be edited by an attacker who reaches it.
#
# The default command deliberately binds 0.0.0.0 with enrollment configured:
# -enroll-token-file and -users-file make agent sync require mutual TLS and a signed
# envelope, and close the console and GET /api/v1/devices behind the operator accounts;
# without those files the server exits instead of serving an unauthenticated
# non-loopback listener (cmd/cscanner-server/main.go). Each account has its own password
# hash and role, and every sign-in and administrative action is appended to
# /data/audit/audit.jsonl. Repeated sign-in failures lock the account and the peer
# address out for a cooldown capped at five minutes, which slows guessing but is
# not a substitute for a strong password, so publish the port to the management
# network only.
# syntax=docker/dockerfile:1

# Build with the patched Go release the workflow pins (.github/workflows/ci.yml GO_VERSION), so the
# image's standard library is the one govulncheck cleared and the one the tested binaries use.
# go.mod keeps `go 1.22` as the language minimum; that is a language version, not a toolchain to
# build a shipped image with — 1.22.12's standard library carries 54 advisories against this code.
FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
ARG VERSION=0.0.0
ENV CGO_ENABLED=0 GOOS=linux GOFLAGS=-trimpath
RUN go build -ldflags "-s -w -X cscanner/internal/buildinfo.Version=${VERSION}" \
        -o /out/cscanner-server ./cmd/cscanner-server \
    && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
ARG VERSION=0.0.0
LABEL org.opencontainers.image.title="CScanner Server" \
      org.opencontainers.image.description="CScanner management server (pre-alpha)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT"

COPY LICENSE /licenses/LICENSE
COPY --from=build /out/cscanner-server /usr/local/bin/cscanner-server
# Owned by the distroless nonroot user (65532) so a named volume inherits an owner the
# server can write. A bind mount has to be chowned to 65532 by the operator.
COPY --from=build --chown=65532:65532 /out/data /data

EXPOSE 8443
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/cscanner-server"]
CMD ["-addr", "0.0.0.0:8443", \
     "-data-dir", "/data", \
     "-enroll-token-file", "/etc/cscanner/enroll-tokens.json", \
     "-users-file", "/etc/cscanner/users.json", \
     "-tls-cert", "/etc/cscanner/tls/server.crt", \
     "-tls-key", "/etc/cscanner/tls/server.key"]
