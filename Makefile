TOOLCHAIN_PATH := $(HOME)/.local/go/bin:$(HOME)/go/bin:$(HOME)/.local/bin:$(PATH)
export PATH := $(TOOLCHAIN_PATH)

BINARY := ./bin/cagility
VERSION ?= v0.1.0-dev

.PHONY: build test lint vuln conformance check

build:
	@mkdir -p ./bin
	PATH="$(TOOLCHAIN_PATH)" CGO_ENABLED=0 go build -ldflags "-X github.com/omarharoun/cagility/internal/cli.Version=$(VERSION)" -o $(BINARY) ./cmd/cagility

test:
	PATH="$(TOOLCHAIN_PATH)" go test -race -count=1 ./...

lint:
	PATH="$(TOOLCHAIN_PATH)" golangci-lint run

vuln:
	PATH="$(TOOLCHAIN_PATH)" govulncheck ./...

conformance:
	@if [ -d ./internal/probe ]; then \
		PATH="$(TOOLCHAIN_PATH)" go test -race -count=1 -tags conformance ./internal/probe/...; \
	else \
		echo "internal/probe not yet present; skipping conformance tests"; \
	fi

check: lint vuln test conformance
