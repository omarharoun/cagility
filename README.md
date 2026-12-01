# cagility

`cagility` is an open-source, read-only TLS 1.3 post-quantum key-exchange verifier. It probes TLS endpoints across three key-exchange offer profiles (`pq-offered`, `pq-only`, `classical-only`), records which group the server selects, evaluates policies, and emits deterministic reports and a CycloneDX 1.7 Cryptography Bill of Materials (CBOM).

> **Report Wording Policy:** Probe output always states **"server selects hybrid for PQ-capable clients"**. Server-side probes measure only what the server selects for the verifier's client and do not prove what every real client negotiates. Unknown, unreachable, and failed handshakes fail closed as `unknown` or their respective failure outcome.

## Quick Start

Build the binary and verify its Go TLS stack self-test and sample targets:

```bash
make build
./bin/cagility version
./bin/cagility verify --targets testdata/targets.yaml --policy testdata/policy.yaml --out ./out
```

Inspect the generated outputs in `./out`:
- `./out/observations.jsonl` — sorted newline-delimited probe observations
- `./out/findings.json` — sorted policy evaluation findings
- `./out/cbom.json` — CycloneDX 1.7 CBOM JSON

## Installation & Build

### From Source

Requires Go `1.27.4` (pinned in `go.mod`):

```bash
make build
# Static binary written to ./bin/cagility
```

### Container Image

Build a minimal distroless static image (`CGO_ENABLED=0`, non-root):

```bash
docker build --build-arg VERSION=v0.1.0 -t cagility:v0.1.0 .
docker run --rm cagility:v0.1.0 version
```

## CLI Reference (`v0.1`)

### `cagility version`

Prints the `cagility` version and the Go runtime version used to build it.

### `cagility verify`

```bash
cagility verify --targets testdata/targets.yaml --policy testdata/policy.yaml --out ./out [--strict] [--redact-hostnames]
cagility verify --kube-context prod --namespaces payments,edge --policy testdata/policy.yaml --out ./out
```

#### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--targets <file.yaml>` | — | Path to a YAML target inventory file (mutually exclusive with `--kube-context`). |
| `--kube-context <context>` | — | Kubernetes context for read-only discovery (`list`/`get` only). |
| `--namespaces <ns1,ns2>` | all | Comma-separated namespace allowlist applied to discovered targets. |
| `--policy <policy.yaml>` | — | Path to a YAML policy file (single or multi-document). |
| `--out <dir>` | — | Directory where `observations.jsonl`, `findings.json`, and `cbom.json` are written (created if needed). |
| `--strict` | `false` | Exit with code `2` when any finding or observation has status/outcome `unknown` (or `handshake-failed`/`unreachable` without a policy). |
| `--redact-hostnames` | `false` | Replace hostnames, SNI values, and service names with a salted SHA-256 pseudonym across all outputs (`stdout`, `observations.jsonl`, `findings.json`, `cbom.json`). |
| `--skip-selftest` | `false` | Skip the startup hybrid TLS self-test (for debugging only; emits a warning to stderr). |
| `--concurrency <n>` | `10` | Maximum concurrent probe workers. |
| `--timeout <duration>` | `5s` | Per-probe TLS handshake timeout. |

#### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All evaluated findings pass (or no failures when no policy is provided, unless `--strict` triggers `2`). |
| `1` | At least one policy finding has status `fail`. |
| `2` | At least one finding or observation is `unknown` under `--strict` (and no `fail` findings). |
| `3` | Usage error, startup self-test failure, discovery/policy load error, or internal error. |

## Kubernetes Read-Only RBAC

When running with `--kube-context`, `cagility` performs read-only discovery (`list` and `get` only) and never modifies cluster state or creates pods. Grant the minimal `ClusterRole` below:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cagility-verifier-readonly
rules:
  - apiGroups: [""]
    resources: ["services", "namespaces"]
    verbs: ["get", "list"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["ingresses"]
    verbs: ["get", "list"]
  - apiGroups: ["gateway.networking.k8s.io"]
    resources: ["gateways"]
    verbs: ["get", "list"]
  - apiGroups: ["networking.istio.io"]
    resources: ["gateways"]
    verbs: ["get", "list"]
```

## Development

Run the full verification suite (`golangci-lint`, `govulncheck`, race-enabled unit/integration tests, and TLS conformance matrix):

```bash
make check
```

Individual targets:
- `make build` — build `./bin/cagility` with `CGO_ENABLED=0`
- `make test` — `go test -race -count=1 ./...`
- `make lint` — `golangci-lint run`
- `make vuln` — `govulncheck ./...`
- `make conformance` — `go test -race -count=1 -tags conformance ./internal/probe/...`

See [docs/SPEC.md](docs/SPEC.md) and [SECURITY.md](SECURITY.md) for architecture and security details.
