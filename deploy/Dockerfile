# One Dockerfile, one image per service, selected by SERVICE.
#
# Section 11 asks for a "minimal software surface — small auditable service; no
# shell or package manager at runtime" on the nodes that hold keys. A scratch
# image gets that literally: a statically linked binary, a CA bundle, and
# nothing else. There is no shell to pivot into and nothing to install.
#
#   docker build --build-arg SERVICE=hmacsvc/cmd/hmacsvc -t xogtatech/artio-custody-hmacsvc .
#
# The builder is pinned by digest-less tag here for convenience; a real pipeline
# should pin the digest so the toolchain is not a moving part.

ARG GO_VERSION=1.26

FROM golang:${GO_VERSION}-alpine AS build
ARG SERVICE
ARG TARGETARCH

WORKDIR /src

# The module files first, so a source-only change does not re-resolve modules.
COPY go.work ./
COPY core/go.mod core/go.sum* core/
COPY fileio/go.mod fileio/go.sum* fileio/
COPY keycustody/go.mod keycustody/go.sum* keycustody/
COPY hmacsvc/go.mod hmacsvc/go.sum* hmacsvc/
COPY vaultsvc/go.mod vaultsvc/go.sum* vaultsvc/
COPY tokenizesvc/go.mod tokenizesvc/go.sum* tokenizesvc/
COPY rotatesvc/go.mod rotatesvc/go.sum* rotatesvc/
COPY gateway/go.mod gateway/go.sum* gateway/
RUN go mod download all 2>/dev/null || true

COPY . .

# CGO off is not an optimisation here. Section 15 requires the CGO audit
# because a single cgo dependency makes the cross-compilation paths
# container-only; keeping it off is also what allows a scratch image.
#
# The build flags strip the symbol table and the build path: a stack trace from
# a process holding k_index should not carry the developer's directory layout,
# and section 11 wants that process scrubbed from crash telemetry anyway.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/service ./${SERVICE}

# A CA bundle for the Vault and Postgres TLS connections. Copied from the
# builder rather than installed at runtime, because the runtime has no package
# manager.
FROM alpine:3 AS certs
# Only the CA bundle leaves this stage; the current ca-certificates of the
# Alpine release is what is wanted, and Alpine drops superseded versions, so a
# pin would break the build at the next CA update.
# hadolint ignore=DL3018
RUN apk add --no-cache ca-certificates

FROM scratch
# The runtime is scratch: there is no shell or probe binary for a HEALTHCHECK
# to run. Kubernetes probes the service's /live and /ready endpoints instead.
# checkov:skip=CKV_DOCKER_2: scratch image with no probe binary; liveness and readiness are Kubernetes probes
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/service /service

# Non-root. Section 11's hardening assumes an attacker who reaches the process
# still has to escalate to read anything else on the node; running as uid 0
# hands them that for free.
#
# A numeric uid rather than a name because there is no /etc/passwd in scratch.
USER 65532:65532

ENTRYPOINT ["/service"]
