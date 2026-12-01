# cagility

`cagility` is an open-source TLS 1.3 post-quantum key-exchange verifier, CycloneDX CBOM inventory toolkit, and policy-driven rollout planner. It probes TLS endpoints across three key-exchange offer profiles (`pq-offered`, `pq-only`, `classical-only`), records which group the server selects, merges live CBOMs with CBOMkit outputs, simulates group retirements, and plans reversible configuration changes across `istio`, `consul`, `openssl-policy`, and `pr-bot`.

> **Report Wording Policy:** Probe and simulation output always states **"server selects hybrid for PQ-capable clients"**. Server-side probes measure only what the server selects for the verifier's client and do not prove what every real client negotiates. Unknown, unreachable, and failed handshakes fail closed as `unknown` or their respective failure outcome.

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
docker build --build-arg VERSION=v0.5.0 -t cagility:v0.5.0 .
docker run --rm cagility:v0.5.0 version
```

## CLI Reference

### `v0.1` — `cagility version` and `cagility verify`

`cagility version` prints the `cagility` version and the Go runtime version used to build it.

`cagility verify` runs the startup hybrid TLS self-test, checks Go runtime compatibility against the embedded `compat.yaml` matrix (emitting a non-fatal warning to stderr if outside supported bounds), probes TLS 1.3 endpoints, evaluates policies, and writes deterministic reports and `cbom.json`:

```bash
cagility verify --targets testdata/targets.yaml --policy testdata/policy.yaml --out ./out [--strict] [--redact-hostnames]
cagility verify --kube-context prod --namespaces payments,edge --policy testdata/policy.yaml --out ./out
```

#### `verify` Flags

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

#### `verify` Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All evaluated findings pass (or no failures when no policy is provided, unless `--strict` triggers `2`). |
| `1` | At least one policy finding has status `fail`. |
| `2` | At least one finding or observation is `unknown` under `--strict` (and no `fail` findings). |
| `3` | Usage error, startup self-test failure, discovery/policy load error, or internal error. |

---

### `v0.2` — `cagility import` (CBOMkit Inventory Merge)

Merges live `cagility` CycloneDX CBOM output with one or more CBOMkit (CycloneDX 1.6 or 1.7) documents into a single deduplicated CycloneDX 1.7 CBOM, preserving `evidence.occurrences`, provenance tags (`cagility:source`), and dependency edges, and validates the merged output against the bundled CycloneDX 1.7 JSON schema:

```bash
cagility import \
  --live ./out/cbom.json \
  --cbomkit testdata/cbomkit/cbomkit-go-1.6.json \
  --cbomkit testdata/cbomkit/cbomkit-gateway-1.7.json \
  --out ./out/merged-cbom.json
```

#### `import` Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--cbomkit <file>` | — | Path to a CBOMkit CycloneDX 1.6/1.7 JSON file (repeatable; at least one required). |
| `--live <cbom.json>` | — | Optional path to a live `cagility` CycloneDX CBOM JSON file. |
| `--out <merged.json>` | stdout | Destination file for the schema-validated merged CycloneDX 1.7 CBOM JSON. |

---

### `v0.3` — `cagility plan`, `cagility apply`, and `cagility rollback` (`istio` & `consul`)

Turns failing findings (or discovered adapter assets) into deterministic, wave-ordered, reversible rollout plans using `compat.yaml` compatibility checks, executes them in `pr` (default) or approved `direct` mode with optional post-apply TLS re-probes, and rolls back automatically on postcheck failure or manually via `cagility rollback`.

```bash
# 1. Build a wave-ordered rollout plan (non-production wave first, then production batches)
cagility plan \
  --adapter istio \
  --manifest-dir testdata/adapters/istio \
  --policy testdata/policy.yaml \
  --out ./out/plan.json

# 2. Emit reviewable PR patches/manifests without mutating live targets (default --mode pr)
cagility apply --plan ./out/plan.json --mode pr --out-dir ./out/pr --out ./out/receipts.json

# 3. Or apply directly with explicit approver and post-apply re-probe verification
cagility apply \
  --plan ./out/plan.json \
  --mode direct \
  --approve platform-oncall \
  --allow-direct \
  --postcheck \
  --kube-context prod \
  --out ./out/receipts.json

# 4. Restore exact prior state from a Receipt, []Receipt, or ExecutionReport JSON
cagility rollback --receipt ./out/receipts.json --kube-context prod
```

#### `plan` Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--adapter <name>` | — | Required adapter: `istio`, `consul`, `openssl-policy`, or `pr-bot`. |
| `--findings <findings.json>` | — | Optional path to `findings.json` from `cagility verify`. |
| `--observations <obs.jsonl>` | — | Optional path to `observations.jsonl` (paired with `--findings` or `--policy`). |
| `--policy <policy.yaml>` | — | Optional YAML policy controlling desired groups and classical fallback retention. |
| `--manifest-dir <dir>` | — | Directory of local Istio or Consul manifests/configs. |
| `--kube-context <ctx>` | — | Kubernetes context for cluster `istio` ConfigMap or `consul` Mesh CRD discovery. |
| `--repo <dir>` | — | Target Go repository directory (for `pr-bot`). |
| `--host-config <path>` | — | Path to OpenSSL or Consul host configuration file/directory. |
| `--cbom <cbom.json>` | — | CycloneDX CBOM JSON file containing code occurrences (for `pr-bot`). |
| `--allow-unknown-versions` | `false` | Permit component versions not listed in `compat.yaml`. |
| `--batch-size <n>` | `5` | Maximum number of steps per production rollout wave. |
| `--out <plan.json>` | stdout | Output path for the deterministic `RolloutPlan` JSON. |

#### `apply` and `rollback` Flags

| Command | Flag | Default | Description |
| --- | --- | --- | --- |
| `apply` | `--plan <plan.json>` | — | Required `RolloutPlan` JSON produced by `cagility plan`. |
| `apply` | `--mode <pr\|direct>` | `pr` | Execution mode (`pr` emits artifacts/branches; `direct` patches target configs). |
| `apply` | `--approve <name>` | — | Approver identity (required when `--mode direct`). |
| `apply` | `--allow-direct` | `false` | Explicit opt-in flag for `--mode direct`. |
| `apply` | `--out-dir <dir>` | — | Output directory for PR patches, manifests, `.pmod`, Ansible snippets, or PR bundles. |
| `apply` | `--out <receipts.json>` | stdout | Destination file for `ExecutionReport` JSON (written even if a step triggers auto-rollback). |
| `apply` | `--postcheck` | `true` in `direct`, `false` in `pr` | Re-probe targets after apply; any failure triggers automatic `Rollback`. |
| `apply` / `rollback` | `--kube-context <ctx>` | — | Kubernetes context for direct cluster updates/rollbacks. |
| `rollback` | `--receipt <receipt.json>` | — | Required `Receipt`, `[]Receipt`, or `ExecutionReport` JSON to restore prior state. |

---

### `v0.4` — `cagility swap-simulate` and `openssl-policy` Adapter

`cagility swap-simulate` probes targets with a retired group removed from the offered ClientHello curves (without changing any server configuration) to predict which endpoints `will-succeed`, `will-fail`, or remain `unknown`:

```bash
cagility swap-simulate --retire X25519 --targets testdata/targets.yaml --out ./out
```

- Writes `./out/swap-simulation.json` when `--out` is set and prints a deterministic summary table to stdout with `"server selects hybrid for PQ-capable clients"`.
- Accepts `--retire <group>` (required, name or codepoint), `--targets`, `--kube-context`, `--namespaces`, `--out`, `--concurrency` (default `10`), and `--timeout` (default `5s`).

The `openssl-policy` adapter inspects host `openssl.cnf` and `.pmod` files, checks OpenSSL `>=3.5.0` in `compat.yaml`, emits reviewable patches (`openssl.cnf.patch`, `cagility-pq.pmod`, and `ansible-openssl-pq.yml`) in `--mode pr`, and fails closed on `--mode direct`:

```bash
cagility plan --adapter openssl-policy --host-config testdata/adapters/openssl --out ./out/openssl-plan.json
cagility apply --plan ./out/openssl-plan.json --mode pr --out-dir ./out/openssl-pr --out ./out/openssl-receipt.json
cagility rollback --receipt ./out/openssl-receipt.json
```

---

### `v0.5` — `pr-bot` Adapter (Go Source Code Remediation)

`pr-bot` reads CycloneDX CBOM code occurrences and scans Go ASTs for hardcoded classical `CurvePreferences` (`[]tls.CurveID{...}`), checks the repo's `go.mod` toolchain version against `compat.yaml`, rewrites `CurvePreferences` to lead with `tls.X25519MLKEM768` (keeping `tls.X25519` fallback unless policy forbids it), creates a PR branch (`cagility/pq-curvepreferences`) + `pr-bundle.json`/`.patch`, and restores byte-for-byte on `rollback`:

```bash
cagility plan --adapter pr-bot --repo ./my-go-service --cbom ./testdata/adapters/prbot/cbom.json --out ./out/prbot-plan.json
cagility apply --plan ./out/prbot-plan.json --mode pr --out-dir ./out/prbot-artifacts --out ./out/prbot-receipt.json
cagility rollback --receipt ./out/prbot-receipt.json
```

## Kubernetes Read-Only RBAC

When running `cagility verify` or `cagility swap-simulate` with `--kube-context`, `cagility` performs read-only discovery (`list` and `get` only) and never modifies cluster state or creates pods. Grant the minimal `ClusterRole` below:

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
