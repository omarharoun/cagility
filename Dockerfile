# SPDX-License-Identifier: Apache-2.0

FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=v0.5.0
ARG TARGETOS=linux
ARG TARGETARCH

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -trimpath \
    -ldflags="-s -w -X github.com/omarharoun/cagility/internal/cli.Version=${VERSION}" \
    -o /out/cagility \
    ./cmd/cagility

FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION=v0.5.0

LABEL org.opencontainers.image.source="https://github.com/omarharoun/cagility" \
      org.opencontainers.image.url="https://cagility.io" \
      org.opencontainers.image.title="cagility" \
      org.opencontainers.image.description="TLS 1.3 post-quantum hybrid key-exchange verifier and CycloneDX CBOM generator" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"

COPY --from=builder /out/cagility /cagility

USER nonroot:nonroot

ENTRYPOINT ["/cagility"]
