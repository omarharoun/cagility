# SPDX-License-Identifier: Apache-2.0

FROM golang:1.27.4-bookworm AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=v0.1.0
RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w -X github.com/omarharoun/cagility/internal/cli.Version=${VERSION}" \
    -o /out/cagility \
    ./cmd/cagility

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/cagility /cagility

USER nonroot:nonroot

ENTRYPOINT ["/cagility"]
