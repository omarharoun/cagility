# Changelog

All notable changes to `cagility` will be documented in this file.

## [Unreleased]

## [0.5.0] - 2026-12-03

### Security
- **Fail-closed `--allow-direct` guard (`internal/cli/apply.go`)**: Fixed `cagility apply --mode direct` so direct mutations strictly require **both** `--allow-direct` and `--approve <identity>`, failing closed with exit code `3` if either flag is omitted.

### Added
- **CBOM Algorithm Assessment (`cagility assess`, `internal/assess`, `internal/cli/assess.go`)**: Added an embedded standards-cited algorithm/protocol registry (`algorithms.yaml` covering FIPS 203/204/205, RFC 10024, NIST IR 8547, SP 800-131A, and CNSA 2.0 notes) and `cagility assess` command classifying CycloneDX 1.6/1.7 CBOM assets into `deprecated-classical`, `quantum-vulnerable`, `classical-adequate`, `pq-hybrid-or-standardized`, or fail-closed `unknown` with `--format table|json|markdown|sarif`, `--fail-on`, `--strict`, service dependency mapping, and source occurrence traceability.
- **`pr-bot` Adapter (`internal/adapter/prbot`)**: Reads CycloneDX CBOM `evidence.occurrences` and scans Go ASTs (`go/parser`, `go/ast`, `go/format`) for hardcoded classical `CurvePreferences`, validates `go.mod` Go versions against `compat.yaml`, creates deterministic PR branches (`cagility/pq-curvepreferences`) and `pr-bundle.json`/`.patch` artifacts in `pr` mode, supports approved `direct` mode, and restores exact file bytes and git state on `Rollback`.
- **CLI Integration & v0.5 Gate (`internal/cli`)**: Wired `--repo` and `--cbom` flags into `cagility plan`, `cagility apply`, and `cagility rollback`, plus end-to-end `TestV05GatePRBotCLI` verifying `go vet ./...`, `go test -race ./...`, and byte-for-byte rollback.
- **Zero-config CLI UX (`internal/cli/verify.go`, `internal/discover/targets_parse.go`)**: Added positional endpoint arguments (`cagility verify example.com api.example.com:8443`, default port `443`, `SNI = host`), stdin piping (`--targets -` accepting YAML or newline-delimited `host[:port]`), `--kube` shorthand using default kubeconfig / `InClusterConfig`, and concise Cobra `Example:` blocks across subcommands.
- **SARIF 2.1.0 & Markdown Reports (`internal/report`)**: Added `--format table|json|markdown|sarif` on `cagility verify` and emitted `findings.sarif` (GitHub Code Scanning compatible) and `summary.md` (`$GITHUB_STEP_SUMMARY` compatible) alongside `observations.jsonl`, `findings.json`, and `cbom.json` when `--out` is set.
- **`swap-simulate` Hardening (`internal/cli/swap_simulate.go`)**: Wired Go runtime compatibility check, fail-closed startup hybrid TLS self-test (`--skip-selftest` available with warning), and `--redact-hostnames` support into `cagility swap-simulate`.
- **Distribution, CI & Kubernetes Packaging**: Added GoReleaser v2 config (`.goreleaser.yaml`) with multi-arch binaries, SBOMs, keyless Cosign signing, and Homebrew tap config; multi-arch GHCR container publishing and build provenance attestations (`actions/attest-build-provenance`) in `.github/workflows/release.yml`; reusable composite GitHub Action (`action.yml`); read-only Helm CronJob chart (`charts/cagility`); and `kubectl` Krew manifest (`packaging/krew/cagility.yaml`).
- **Ecosystem Integration Kits (`docs/integrations/`, `docs/DESIGN_PARTNER_AUDIT.md`)**: Added CycloneDX Tool Center submission metadata (`cyclonedx-tool-center.json`), OWASP Dependency-Track upload recipe (`dependency-track.md`), PQCA `cbomkit-theia` + `cagility` companion workflow (`pqca-cbomkit.md`), GitHub Actions + SARIF guide (`github-action.md`), and the 30-Minute Read-Only Cluster Audit playbook (`DESIGN_PARTNER_AUDIT.md`).

### Changed
- **Canonical `cagility.io` Domain Migration**: Migrated policy `apiVersion`, Kubernetes annotations, and planner data-lifetime labels to `cagility.io` (`cagility.io/v1alpha1`, `cagility.io/probe`, `cagility.io/tls-ports`, `cagility.io/data-lifetime`) across code, test fixtures, and documentation.
- **Documentation & Stability Tiers**: Overhauled `README.md` with a `<60s` quick start, explicit command stability tiers (`Stable` / `Beta` / `Experimental`), CI/CD & Kubernetes snippets, and tightened read-only RBAC (removing unused `namespaces` permission); updated `SECURITY.md` and `AGENTS.md` to reflect v0.1–v0.5 scope while preserving all non-negotiable wording and fail-closed rules.
- **Version Resolution (`internal/cli/version.go`)**: Unified default dev version to `v0.5.0-dev` with `runtime/debug.ReadBuildInfo()` fallback so `go install github.com/omarharoun/cagility/cmd/cagility@v0.5.0` reports the installed tag.

### Fixed
- **`--strict` Exit-Code Handling (`internal/report/report.go`)**: Ensured `--strict` returns exit code `2` when unmatched targets have `pq-offered` outcomes of `unknown`, `handshake-failed`, or `unreachable` (even when other targets matched and passed policy), while ensuring diagnostic `pq-only` failures on classical-only servers do not trigger false exit `2`.
- **Explicit OpenSSL Host Config (`internal/adapter/opensslpolicy`)**: Removed implicit fallback to `testdata/adapters/openssl` when `--host-config` is omitted; returns a clear error instead.

## [0.4.0] - 2026-12-01

### Added
- **Swap Simulator (`internal/swap`)**: Read-only simulation (`swap.Simulate`) that removes a retired key-exchange group from offered ClientHello curves, classifies `will-succeed` / `will-fail` / `unknown`, and writes deterministic JSON and terminal summary tables using `"server selects hybrid for PQ-capable clients"`.
- **`openssl-policy` Adapter (`internal/adapter/opensslpolicy`)**: Inspects `openssl.cnf` and `.pmod` files, checks OpenSSL compatibility (`>=3.5.0`), generates unified patches (`openssl.cnf.patch`), `update-crypto-policies` modules (`cagility-pq.pmod`), and Ansible playbook snippets (`ansible-openssl-pq.yml`) in `pr` mode, unconditionally rejects `direct` mode, and restores or cleans up artifacts on `Rollback`.
- **CLI Integration & v0.4 Gate (`internal/cli`)**: Added `cagility swap-simulate` command and `TestV04GateSwapSimulateAndOpenSSLPolicyCLI`.

## [0.3.0] - 2026-12-01

### Added
- **Compatibility Matrix & Adapter Contract (`internal/compat`, `internal/adapter`)**: Embedded `compat.yaml` matrix for Go, Envoy, Istio, Consul, and OpenSSL with fail-closed version checking, shared `Adapter` interface, unified diff helper, and `ValidateApplyAuth` guard; wired non-fatal Go runtime compatibility warning into `cagility verify`.
- **Istio & Consul Adapters (`internal/adapter/istio`, `internal/adapter/consul`)**: Discovery, pure planning, idempotent `pr`/`direct` application, and exact-state rollback across Istio ConfigMaps/manifests and Consul Mesh CRDs/agent JSON & HCL configs.
- **Wave Planner & Orchestrator (`internal/planner`)**: Pure deterministic `BuildPlan` with `cagility.io/data-lifetime` and exposure ranking, non-production wave first and batched production waves, classical fallback retention unless forbidden by policy, and `Execute` orchestration with compat/`pq-only` dependency prechecks, post-apply TLS re-probes, and automatic rollback on postcheck failure.
- **CLI Integration & v0.3 Gate (`internal/cli`)**: Added `cagility plan`, `cagility apply`, and `cagility rollback` commands and `TestV03GatePlanApplyRollbackCLI`.

## [0.2.0] - 2026-12-01

### Added
- **CBOMkit Importer & Merger (`internal/importer`)**: Parses CycloneDX 1.6 and 1.7 CBOM documents and deterministically merges them with live `cagility` CBOMs into a single CycloneDX 1.7 CBOM with deduplicated services, protocols, and algorithms, `cagility:source` provenance tags, preserved `evidence.occurrences`, and rewritten dependency edges.
- **Embedded CycloneDX 1.7 Schema Validation (`internal/cbom`)**: Added offline `cbom.ValidateJSON` using embedded CycloneDX 1.7 JSON schemas.
- **CLI Integration & v0.2 Gate (`internal/cli`)**: Added `cagility import` command (`--cbomkit`, `--live`, `--out`) and `TestV02GateImportCLI`.

## [0.1.0] - 2026-12-01

### Added
- **Scaffolding & Docs (`M0`, `M9`)**: Repository layout, `Makefile`, CI and signed release workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml`), multi-stage distroless `Dockerfile`, Apache-2.0 license, `SECURITY.md`, ADRs (`docs/adr/`), `docs/SPEC.md`, and `testdata/` sample targets and policies.
- **Data Model & Group Registry (`M1`)**: `Target`, `Observation`, and `Finding` types (`internal/model`) and embedded IANA key-exchange group registry (`internal/groups`) covering `X25519`, `P-256`, `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` with fail-closed unknown codepoint handling.
- **TLS Prober & Startup Self-Test (`M2`, `M3`)**: Read-only TLS 1.3 prober (`internal/probe`) supporting `pq-offered`, `pq-only`, and `classical-only` modes, clean `close_notify` teardown with zero application data, cross-mode `possible-clienthello-size-issue` and `tls13-not-supported` flags, offline `internal/testutil` servers and size-dropping proxy, conformance tests, and fail-closed startup hybrid self-test (`internal/selftest`).
- **Discovery & Rate-Limited Runner (`M4`, `M8`)**: Line-numbered YAML target inventory loader (`discover.FromFile`), read-only Kubernetes discovery (`discover.FromKubernetes` for Services, Ingresses, Gateway API, and Istio Gateways), and bounded worker pool (`internal/runner`) with per-probe timeouts, namespace allowlist, and 5-minute in-process rate-limit cache.
- **Policy Engine (`M5`)**: Single/multi-document YAML policy loader and pure deterministic evaluator (`internal/policy`) supporting `keyExchange`, `tlsMinVersion`, `allowedGroups`, and `deniedGroups` rules, selector specificity precedence, fail-closed `unknown` handling, and date-stamped waivers.
- **Reports & CycloneDX CBOM (`M6`, `M7`)**: Deterministic sorting, salted SHA-256 hostname/service redaction, `observations.jsonl`, `findings.json`, aligned terminal summary table with fixed wording (`"server selects hybrid for PQ-capable clients"`), exit codes (`0`/`1`/`2`/`3`), and schema-validated CycloneDX 1.7 CBOM emission (`internal/cbom`).
- **CLI Integration (`cli`)**: `cagility version` and `cagility verify` commands (`internal/cli`) with end-to-end tests covering all exit codes, redaction consistency, `--skip-selftest` warning, and 100-target scale verification.
