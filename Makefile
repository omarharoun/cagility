export PATH := $(HOME)/.local/go/bin:$(HOME)/go/bin:$(HOME)/.local/bin:$(PATH)

BINARY := ./bin/cagility
VERSION ?= v0.1.0-dev

.PHONY: build test lint vuln conformance check

build:
	@mkdir -p ./bin
	CGO_ENABLED=0 go build -ldflags "-X github.com/cagility/cagility/internal/cli.Version=$(VERSION)" -o $(BINARY) ./cmd/cagility

test:
	go test -race -count=1 ./...

lint:
	golangci-lint run

vuln:
	govulncheck ./...

conformance:
	@if [ -d ./internal/probe ]; then \
		go test -race -count=1 -tags conformance ./internal/probe/...; \
	else \
		echo "internal/probe not yet present; skipping conformance tests"; \
	fi

check: lint vuln test conformance
