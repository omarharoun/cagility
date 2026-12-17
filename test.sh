#!/bin/sh
# Builds everything and runs every test: Rust, C, Go, Python.
set -eu
cd "$(dirname "$0")"
cargo build --release
cargo test --release
rm -f target/c-example
cc -Wall -Wextra -Iinclude bindings/c/example.c target/release/libcagility.a -lpthread -o target/c-example 2>/dev/null || cc -Wall -Wextra -Iinclude bindings/c/example.c target/release/libcagility.a -lpthread -o target/c-example
CAGILITY_POLICY=tests/policy.toml ./target/c-example tests/certs/server.pem tests/certs/server.key
(cd bindings/go && go vet ./... && go test -count=1 ./...)
(cd bindings/python && python3 test_cagility.py)
tests/parity.sh
echo "all tests passed"
