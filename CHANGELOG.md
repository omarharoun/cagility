# Changelog

All notable changes to `cagility` will be documented in this file.

## [0.5.0] - 2026-12-01

### Added
- **`pr-bot` Adapter (`internal/adapter/prbot`)**: Reads CycloneDX CBOM `evidence.occurrences` and scans Go ASTs (`go/parser`, `go/ast`, `go/format`) for hardcoded classical `CurvePreferences`, validates `go.mod` Go versions against `compat.yaml`, creates deterministic PR branches (`cagility/pq-curvepreferences`) and `pr-bundle.json`/`.patch` artifacts in `pr` mode, supports approved `direct` mode, and restores exact file bytes and git state on `Rollback`.
- **CLI Integration & v0.5 Gate (`internal/cli`)**: Wired `--repo` and `--cbom` flags into `cagility plan`, `cagility apply`, and `cagility rollback`, plus end-to-end `TestV05GatePRBotCLI` verifying `go vet ./...`, `go test -race ./...`, and byte-for-byte rollback.

## [0.4.0] - 2026-12-01

### Added
- **Swap Simulator (`internal/swap`)**: Read-only simulation (`swap.Simulate`) that removes a retired key-exchange group from offered ClientHello curves, classifies `will-succeed` / `will-fail` / `unknown`, and writes deterministic JSON and terminal summary tables using `"server selects hybrid for PQ-capable clients"`.
- **`openssl-policy` Adapter (`internal/adapter/opensslpolicy`)**: Inspects `openssl.cnf` and `.pmod` files, checks OpenSSL compatibility (`>=3.5.0`), generates unified patches (`openssl.cnf.patch`), `update-crypto-policies` modules (`cagility-pq.pmod`), and Ansible playbook snippets (`ansible-openssl-pq.yml`) in `pr` mode, unconditionally rejects `direct` mode, and restores or cleans up artifacts on `Rollback`.
- **CLI Integration & v0.4 Gate (`internal/cli`)**: Added `cagility swap-simulate` command and `TestV04GateSwapSimulateAndOpenSSLPolicyCLI`.

## [0.3.0] - 2026-12-01

### Added
- **Compatibility Matrix & Adapter Contract (`internal/compat`, `internal/adapter`)**: Embedded `compat.yaml` matrix for Go, Envoy, Istio, Consul, and OpenSSL with fail-closed version checking, shared `Adapter` interface, unified diff helper, and `ValidateApplyAuth` guard; wired non-fatal Go runtime compatibility warning into `cagility verify`.
- **Istio & Consul Adapters (`internal/adapter/istio`, `internal/adapter/consul`)**: Discovery, pure planning, idempotent `pr`/`direct` application, and exact-state rollback across Istio ConfigMaps/manifests and Consul Mesh CRDs/agent JSON & HCL configs.
- **Wave Planner & Orchestrator (`internal/planner`)**: Pure deterministic `BuildPlan` with `cagility.example/data-lifetime` and exposure ranking, non-production wave first and batched production waves, classical fallback retention unless forbidden by policy, and `Execute` orchestration with compat/`pq-only` dependency prechecks, post-apply TLS re-probes, and automatic rollback on postcheck failure.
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
