# cagility

**Config says post-quantum. Does the wire agree?**

`cagility` is an open-source Go CLI that opens real TLS 1.3 handshakes to prove whether a **server selects hybrid for PQ-capable clients** (such as `X25519MLKEM768`), evaluates policy, and emits a schema-validated CycloneDX 1.7 CBOM, SARIF 2.1.0 alerts, and Markdown summaries.

> **Report Wording Policy:** Probe and simulation outputs always state **"server selects hybrid for PQ-capable clients"**. Active server-side probes measure only what the server selects for the verifier's client and do not prove what every real client negotiates. Unreachable, failed, or unreported handshakes fail closed as `unreachable`, `handshake-failed`, or `unknown`—never rounded up.

## 60-Second Quick Start

### 1. Install

```bash
# Signed release binary (Linux, macOS, Windows — see Releases for all architectures)
curl -fsSL https://github.com/omarharoun/cagility/releases/download/v0.5.0/cagility_v0.5.0_darwin_arm64.tar.gz | \
  tar -xz cagility && ./cagility version

# Container image (distroless, non-root, multi-arch)
docker run --rm ghcr.io/omarharoun/cagility:v0.5.0 version

# Go install (requires Go 1.27.4+)
go install github.com/omarharoun/cagility/cmd/cagility@v0.5.0

# Or build from source
make build && ./bin/cagility version
```

Download prebuilt archives, `checksums.txt`, Cosign signatures, and CycloneDX SBOMs from [GitHub Releases](https://github.com/omarharoun/cagility/releases/tag/v0.5.0).

### 2. Verify live endpoints with zero config

```bash
# Probe one or more endpoints directly (defaults to port 443, SNI = host)
cagility verify example.com api.example.com:8443

# Pipe a list of endpoints (newline-delimited host[:port] or YAML) from stdin
printf "example.com\napi.example.com:8443\n" | cagility verify --targets -

# Read-only Kubernetes discovery using your current kubeconfig or in-cluster config
cagility verify --kube --namespaces payments,edge --out ./out
```

When `--out ./out` is provided, `cagility verify` writes deterministic artifacts:
- `./out/observations.jsonl` — sorted newline-delimited TLS 1.3 probe observations
- `./out/findings.json` — sorted policy evaluation findings
- `./out/cbom.json` — schema-validated CycloneDX 1.7 Cryptography Bill of Materials (CBOM)
- `./out/findings.sarif` — SARIF 2.1.0 results for GitHub Code Scanning
- `./out/summary.md` — Markdown report for pull requests and `$GITHUB_STEP_SUMMARY`

To stream machine-readable output directly to stdout, pass `--format table|json|markdown|sarif`.

## Stability Tiers

| Command(s) | Tier | Scope & Safety Posture |
| --- | --- | --- |
| `verify` | **Stable** | Read-only TLS 1.3 handshake probe (`pq-offered`, `pq-only`, `classical-only`), policy evaluation, CycloneDX 1.7 CBOM, SARIF 2.1.0, and Markdown reports. |
| `assess`, `import`, `swap-simulate` | **Beta** | Offline CycloneDX 1.6/1.7 CBOM algorithm classification (`assess`), CBOMkit inventory merge (`import`), and read-only ClientHello group-retirement simulation (`swap-simulate`). |
| `plan`, `apply`, `rollback`, `pr-bot` | **Experimental** | Deterministic rollout planning and local remediation. `--mode pr` writes local patches/manifests or local git branches only (never pushes or opens remote PRs). `--mode direct` requires **both** `--allow-direct` and `--approve <identity>`. |

## CI/CD & Kubernetes Integrations

### GitHub Actions + SARIF Code Scanning

Run `cagility` on pull requests or schedules, post a Job Summary, and upload `findings.sarif` to GitHub Code Scanning:

```yaml
- name: Verify hybrid TLS key exchange
  id: cagility
  uses: omarharoun/cagility@v0.5.0
  with:
    targets: "api.example.com,edge.example.com:8443"
    policy: "testdata/policy.yaml"
    out-dir: "cagility-out"

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.cagility.outputs.sarif-file }}
```

See [docs/integrations/github-action.md](docs/integrations/github-action.md) for the complete workflow with CBOM artifact retention and scheduled drift checks.

### Kubernetes: Read-Only Helm CronJob & `kubectl` Krew

- **Helm Chart (read-only CronJob):** Deploy scheduled in-cluster verification from [`charts/cagility`](charts/cagility) using a minimal read-only `ClusterRole` and non-root distroless container (configure namespaces, policy ConfigMap, and `--redact-hostnames` in `charts/cagility/values.yaml`):
  ```bash
  helm install cagility ./charts/cagility \
    --namespace cagility-system --create-namespace
  ```
- **`kubectl` Krew plugin:** Install or test the Krew manifest in [`packaging/krew/cagility.yaml`](packaging/krew/cagility.yaml) to run `kubectl cagility verify --kube --namespaces payments,edge`.
- **30-Minute Read-Only Cluster Audit:** Follow [docs/DESIGN_PARTNER_AUDIT.md](docs/DESIGN_PARTNER_AUDIT.md) for a zero-write audit playbook with `--redact-hostnames`.

### CBOM Ecosystem: OWASP Dependency-Track & PQCA CBOMkit

- **OWASP Dependency-Track:** Upload `./out/cbom.json` directly to `/api/v1/bom` via `curl` or CI—see [docs/integrations/dependency-track.md](docs/integrations/dependency-track.md).
- **PQCA CBOMkit (`cbomkit-theia`):** Combine static repository/image scans with live wire observations into one merged CycloneDX 1.7 CBOM—see [docs/integrations/pqca-cbomkit.md](docs/integrations/pqca-cbomkit.md).
- **CycloneDX Tool Center:** Ready-to-submit catalog metadata is tracked in [docs/integrations/cyclonedx-tool-center.json](docs/integrations/cyclonedx-tool-center.json).

---

## Verifier Reference (`verify` — Stable)

`cagility verify` runs the fail-closed startup hybrid TLS self-test, checks Go runtime compatibility against the embedded `compat.yaml` matrix (emitting a non-fatal warning to stderr if outside supported bounds), probes TLS 1.3 endpoints across `pq-offered`, `pq-only`, and `classical-only` modes, evaluates optional YAML policies (`apiVersion: cagility.io/v1alpha1`), and writes deterministic reports:

```bash
# Positional endpoints
cagility verify example.com api.example.com:8443 --format markdown

# Inventory file + policy + strict mode + redacted outputs
cagility verify \
  --targets targets.yaml \
  --policy policy.yaml \
  --out ./out \
  --strict \
  --redact-hostnames

# Kubernetes discovery (default context / in-cluster, or named context)
cagility verify --kube --namespaces payments,edge --policy policy.yaml --out ./out
cagility verify --kube-context prod --namespaces payments,edge --policy policy.yaml --out ./out
```

### `verify` Flags

| Flag | Default | Description |
| --- | --- | --- |
| `[host[:port] ...]` | — | Zero-config positional endpoints (default port `443`, `SNI = host`; supports IPv6 `[::1]:8443`). |
| `--targets <file\|->` | — | YAML target inventory file, or `-` to read YAML or newline-delimited `host[:port]` lines from stdin. |
| `--kube` | `false` | Read-only Kubernetes discovery (`list`/`get` only) using the default kubeconfig context or `InClusterConfig`. |
| `--kube-context <context>` | — | Named Kubernetes kubeconfig context for read-only discovery (`list`/`get` only). |
| `--namespaces <ns1,ns2>` | all | Comma-separated namespace allowlist applied to discovered targets. |
| `--policy <policy.yaml>` | — | Path to a YAML policy file (single or multi-document, `apiVersion: cagility.io/v1alpha1`). |
| `--format <fmt>` | `table` | Stdout format: `table`, `json`, `markdown`, or `sarif`. |
| `--out <dir>` | — | Directory where `observations.jsonl`, `findings.json`, `cbom.json`, `findings.sarif`, and `summary.md` are written. |
| `--strict` | `false` | Exit with code `2` when any policy finding is `unknown`, or any unmatched target's primary `pq-offered` probe is `unknown`, `handshake-failed`, or `unreachable` (diagnostic `pq-only` failures on classical servers do not trigger exit `2`). |
| `--redact-hostnames` | `false` | Replace hostnames, SNI values, and service names with a salted SHA-256 pseudonym across all outputs. |
| `--skip-selftest` | `false` | Skip the startup hybrid TLS self-test (debugging only; prints a warning to stderr). |
| `--concurrency <n>` | `10` | Maximum concurrent probe workers. |
| `--timeout <duration>` | `5s` | Per-probe TLS handshake timeout. |

### `verify` Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All evaluated findings pass (or no failures when no policy is provided, unless `--strict` triggers `2`). |
| `1` | At least one policy finding has status `fail`. |
| `2` | At least one finding or unmatched primary `pq-offered` observation is `unknown` / failed / unreachable under `--strict` (and no `fail` findings). |
| `3` | Usage error, startup self-test failure, discovery/policy load error, or internal error. |

### Kubernetes Read-Only RBAC

When running `cagility verify` or `cagility swap-simulate` against a cluster, `cagility` performs read-only discovery (`get` and `list` only) and never modifies cluster state or creates pods. Grant the minimal `ClusterRole` below:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cagility-verifier-readonly
rules:
  - apiGroups: [""]
    resources: ["services"]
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

Services are selected by TLS port name (`https`, `tls`, `grpcs`), `appProtocol`, or annotations `cagility.io/probe: "true"` / `cagility.io/tls-ports: "8443,9443"`. Set `cagility.io/probe: "false"` to opt a Service out.

---

## Extended Crypto-Agility Workflow (Beta & Experimental)

Beyond live verification, `cagility` includes inventory merging, retirement simulation, and policy-driven rollout planning. Review the [Stability Tiers](#stability-tiers) above before using Beta or Experimental commands in production workflows.

<details>
<summary><strong>Beta: <code>cagility assess</code> (CBOM Algorithm &amp; Protocol Assessment)</strong></summary>

Classifies every cryptographic algorithm and protocol in a CycloneDX 1.6 or 1.7 CBOM (from `cagility verify`, `cagility import`, or `cbomkit`) against embedded NIST IR 8547 / CNSA 2.0 / FIPS 203–205 / SP 800-131A guidance as `deprecated-classical`, `quantum-vulnerable`, `classical-adequate`, `pq-hybrid-or-standardized`, or fail-closed `unknown`:

```bash
# Assess a live or merged CBOM
cagility assess ./out/cbom.json

# Fail CI on quantum-vulnerable algorithms and emit SARIF 2.1.0
cagility assess ./out/cbom.json --fail-on quantum-vulnerable --format sarif

# Pipe directly from cagility import and write all formats to ./out/assess
cagility import --live ./out/cbom.json --cbomkit ./cbomkit.json | \
  cagility assess --cbom - --out ./out/assess --strict
```

| Flag | Default | Description |
| --- | --- | --- |
| `[cbom.json]` / `--cbom <file\|->` | — | Path to CycloneDX 1.6/1.7 CBOM JSON, or `-` for stdin. |
| `--format <fmt>` | `table` | Stdout format: `table`, `json`, `markdown`, or `sarif`. |
| `--out <dir>` | — | Directory where `assessment.json`, `assessment.md`, and `assessment.sarif` are written. |
| `--fail-on <threshold>` | `deprecated` | Exit with code `1` on matching assets (`deprecated`, `quantum-vulnerable`, `none`). |
| `--strict` | `false` | Exit with code `2` when unrecognized assets classify as `unknown` (if exit `1` did not trigger). |

</details>

<details>
<summary><strong>Beta: <code>cagility import</code> (CBOMkit Inventory Merge)</strong></summary>

Merges live `cagility` CycloneDX CBOM output with one or more CBOMkit (CycloneDX 1.6 or 1.7) documents into a single deduplicated CycloneDX 1.7 CBOM, preserving `evidence.occurrences`, provenance tags (`cagility:source`), and dependency edges, and validates the merged output against the bundled CycloneDX 1.7 JSON schema:

```bash
cagility import \
  --live ./out/cbom.json \
  --cbomkit testdata/cbomkit/cbomkit-go-1.6.json \
  --cbomkit testdata/cbomkit/cbomkit-gateway-1.7.json \
  --out ./out/merged-cbom.json
```

| Flag | Default | Description |
| --- | --- | --- |
| `--cbomkit <file>` | — | Path to a CBOMkit CycloneDX 1.6/1.7 JSON file (repeatable; at least one required). |
| `--live <cbom.json>` | — | Optional path to a live `cagility` CycloneDX CBOM JSON file. |
| `--out <merged.json>` | stdout | Destination file for the schema-validated merged CycloneDX 1.7 CBOM JSON. |

</details>

<details>
<summary><strong>Beta: <code>cagility swap-simulate</code> (ClientHello Group-Retirement Simulation)</strong></summary>

Probes targets with a retired group removed from the offered ClientHello curves (without changing any server configuration) to predict which endpoints `will-succeed`, `will-fail`, or remain `unknown`. Runs the startup hybrid TLS self-test and Go runtime compatibility check first:

```bash
cagility swap-simulate \
  --retire X25519 \
  --targets targets.yaml \
  --redact-hostnames \
  --out ./out
```

- Writes `./out/swap-simulation.json` when `--out` is set and prints a deterministic summary table to stdout using `"server selects hybrid for PQ-capable clients"`.
- Accepts `--retire <group>` (required, name or codepoint), `--targets`, `--kube-context`, `--namespaces`, `--out`, `--redact-hostnames`, `--skip-selftest`, `--concurrency` (default `10`), and `--timeout` (default `5s`).

</details>

<details>
<summary><strong>Experimental: <code>cagility plan</code>, <code>apply</code>, <code>rollback</code> &amp; Adapters (<code>istio</code>, <code>consul</code>, <code>openssl-policy</code>, <code>pr-bot</code>)</strong></summary>

Turns failing findings (or discovered adapter assets) into deterministic, wave-ordered, reversible rollout plans using `compat.yaml` compatibility checks, executes them in `pr` (default, local artifacts/branches only) or explicitly approved `direct` mode with optional post-apply TLS re-probes, and rolls back automatically on postcheck failure or manually via `cagility rollback`.

```bash
# 1. Build a wave-ordered rollout plan (non-production wave first, then production batches)
cagility plan \
  --adapter istio \
  --manifest-dir testdata/adapters/istio \
  --policy testdata/policy.yaml \
  --out ./out/plan.json

# 2. Emit reviewable local patches/manifests without mutating live targets (default --mode pr)
cagility apply --plan ./out/plan.json --mode pr --out-dir ./out/pr --out ./out/receipts.json

# 3. Direct apply strictly requires BOTH --allow-direct AND --approve <identity>
cagility apply \
  --plan ./out/plan.json \
  --mode direct \
  --allow-direct \
  --approve platform-oncall \
  --postcheck \
  --kube-context prod \
  --out ./out/receipts.json

# 4. Restore exact prior state from a Receipt, []Receipt, or ExecutionReport JSON
cagility rollback --receipt ./out/receipts.json --kube-context prod
```

Additional adapters:
- **`consul`**: Discovers and plans Consul Mesh CRDs (`spec.tls.*.ecdhCurves`) and agent configs (`tls_ecdh_curves`).
- **`openssl-policy`**: Inspects host `openssl.cnf` and `.pmod` files (requiring OpenSSL `>=3.5.0` in `compat.yaml`), emits `openssl.cnf.patch`, `cagility-pq.pmod`, and `ansible-openssl-pq.yml` in `--mode pr`, and fails closed on `--mode direct`.
  ```bash
  cagility plan --adapter openssl-policy --host-config ./openssl-configs --out ./out/openssl-plan.json
  cagility apply --plan ./out/openssl-plan.json --mode pr --out-dir ./out/openssl-pr --out ./out/openssl-receipt.json
  ```
- **`pr-bot`**: Reads CycloneDX CBOM code occurrences, scans Go ASTs for hardcoded classical `CurvePreferences`, validates `go.mod` against `compat.yaml`, rewrites `CurvePreferences` to lead with `tls.X25519MLKEM768` (keeping classical fallback unless policy forbids it), creates a local git branch (`cagility/pq-curvepreferences`) + `pr-bundle.json`/`.patch` (never pushes to remote), and restores byte-for-byte on `rollback`.
  ```bash
  cagility plan --adapter pr-bot --repo ./my-go-service --cbom ./cbom.json --out ./out/prbot-plan.json
  cagility apply --plan ./out/prbot-plan.json --mode pr --out-dir ./out/prbot-artifacts --out ./out/prbot-receipt.json
  ```

#### `plan`, `apply`, and `rollback` Flags

| Command | Flag | Default | Description |
| --- | --- | --- | --- |
| `plan` | `--adapter <name>` | — | Required adapter: `istio`, `consul`, `openssl-policy`, or `pr-bot`. |
| `plan` | `--findings <file>` | — | Optional `findings.json` from `cagility verify`. |
| `plan` | `--observations <file>` | — | Optional `observations.jsonl` (paired with `--findings` or `--policy`). |
| `plan` | `--policy <file>` | — | Optional YAML policy controlling desired groups and classical fallback retention. |
| `plan` | `--manifest-dir <dir>` | — | Local Istio or Consul manifests/configs directory. |
| `plan` | `--kube-context <ctx>` | — | Kubernetes context for cluster `istio` ConfigMap or `consul` Mesh CRD discovery. |
| `plan` | `--repo <dir>` | — | Target Go repository directory (for `pr-bot`). |
| `plan` | `--host-config <path>` | — | Path to OpenSSL or Consul host configuration file/directory (required for `openssl-policy`). |
| `plan` | `--cbom <cbom.json>` | — | CycloneDX CBOM JSON containing code occurrences (for `pr-bot`). |
| `plan` | `--allow-unknown-versions` | `false` | Permit component versions not listed in `compat.yaml`. |
| `plan` | `--batch-size <n>` | `5` | Maximum number of steps per production rollout wave. |
| `plan` | `--out <plan.json>` | stdout | Output path for the deterministic `RolloutPlan` JSON. |
| `apply` | `--plan <plan.json>` | — | Required `RolloutPlan` JSON produced by `cagility plan`. |
| `apply` | `--mode <pr\|direct>` | `pr` | `pr` writes local artifacts/branches only; `direct` patches target configs. |
| `apply` | `--allow-direct` | `false` | Explicit opt-in flag required together with `--approve` when `--mode direct`. |
| `apply` | `--approve <name>` | — | Approver identity required together with `--allow-direct` when `--mode direct`. |
| `apply` | `--out-dir <dir>` | — | Output directory for PR patches, manifests, `.pmod`, Ansible snippets, or PR bundles. |
| `apply` | `--out <receipts.json>` | stdout | Destination file for `ExecutionReport` JSON (written even if auto-rollback triggers). |
| `apply` | `--postcheck` | `true` in `direct`, `false` in `pr` | Re-probe targets after apply; any failure triggers automatic `Rollback`. |
| `apply` / `rollback` | `--kube-context <ctx>` | — | Kubernetes context for direct cluster updates/rollbacks. |
| `rollback` | `--receipt <receipt.json>` | — | Required `Receipt`, `[]Receipt`, or `ExecutionReport` JSON to restore prior state. |

</details>

## Development

Requires Go `1.27.4` (pinned in `go.mod`). Run the full verification suite (`golangci-lint`, `govulncheck`, race-enabled unit/integration tests, and TLS conformance matrix):

```bash
make check
```

Individual targets:
- `make build` — build static `./bin/cagility` (`CGO_ENABLED=0`, `-trimpath`)
- `make test` — `go test -race -count=1 ./...`
- `make lint` — `golangci-lint run`
- `make vuln` — `govulncheck ./...`
- `make conformance` — `go test -race -count=1 -tags conformance ./internal/probe/...`

See [docs/SPEC.md](docs/SPEC.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md) for architecture, security boundaries, and release history.
