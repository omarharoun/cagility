TOOLCHAIN_PATH := $(HOME)/.local/go/bin:$(HOME)/go/bin:$(HOME)/.local/bin:$(PATH)
export PATH := $(TOOLCHAIN_PATH)

BINARY := ./bin/cagility
VERSION ?= v0.5.0-dev
LDFLAGS := -s -w -X github.com/omarharoun/cagility/internal/cli.Version=$(VERSION)

.PHONY: build install clean fmt test lint vuln conformance check

build:
	@mkdir -p ./bin
	PATH="$(TOOLCHAIN_PATH)" CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/cagility

install:
	PATH="$(TOOLCHAIN_PATH)" CGO_ENABLED=0 go install -trimpath -ldflags="$(LDFLAGS)" ./cmd/cagility

clean:
	rm -rf ./bin ./dist ./out

fmt:
	PATH="$(TOOLCHAIN_PATH)" gofmt -s -w ./cmd ./internal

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
