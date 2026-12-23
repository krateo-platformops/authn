# Build environment
# -----------------
# The builder runs on the building machine's own platform and cross-compiles: no emulation.
# Nothing in this stage may run the compiled binary.
FROM --platform=$BUILDPLATFORM golang:1.26-trixie AS builder
LABEL stage=builder

ARG DEBIAN_FRONTEND=noninteractive

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates openssl git tzdata && \
  update-ca-certificates && \
  rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY go.mod go.mod
COPY go.sum go.sum
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
RUN go mod download

COPY apis/ apis/
COPY internal/ internal/
# Every file of package main (go build ignores the _test.go files).
COPY *.go ./

# Build. VERSION and BUILD stamp main.Version / main.Build, which /health and the
# startup log report; release-tag.yaml passes the tag and the commit. A build without
# them (a PR validation or a local build) reports "dev".
ARG VERSION=dev
ARG BUILD=unknown
# The platform the image is for. -s -w leaves the symbol table and the debug information out:
# the builder's strip can't read another platform's binary.
# The last line checks the binary: with no TARGETARCH go builds for the builder's own
# platform, and an arm64 image with an amd64 binary in it would pass unnoticed.
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GO111MODULE=on GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -a \
      -ldflags "-s -w -X main.Version=${VERSION} -X main.Build=${BUILD}" \
      -o /bin/server . && \
    : "${TARGETARCH:?not set in this stage}" && go version -m /bin/server | grep "GOARCH=${TARGETARCH}$"

# Deployment environment
# ----------------------
FROM gcr.io/distroless/static:nonroot

#COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

COPY --from=builder /bin/server /bin/server

USER nonroot:nonroot

ENTRYPOINT ["/bin/server"]