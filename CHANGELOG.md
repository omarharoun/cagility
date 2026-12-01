# Changelog

All notable changes to `cagility` will be documented in this file.

## [0.1.0] - 2026-12-01

### Added
- **Scaffolding & Docs (`M0`, `M9`)**: Repository layout, `Makefile`, CI and signed release workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml`), multi-stage distroless `Dockerfile`, Apache-2.0 license, `SECURITY.md`, ADRs (`docs/adr/`), `docs/SPEC.md`, and `testdata/` sample targets and policies.
- **Data Model & Group Registry (`M1`)**: `Target`, `Observation`, and `Finding` types (`internal/model`) and embedded IANA key-exchange group registry (`internal/groups`) covering `X25519`, `P-256`, `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` with fail-closed unknown codepoint handling.
- **TLS Prober & Startup Self-Test (`M2`, `M3`)**: Read-only TLS 1.3 prober (`internal/probe`) supporting `pq-offered`, `pq-only`, and `classical-only` modes, clean `close_notify` teardown with zero application data, cross-mode `possible-clienthello-size-issue` and `tls13-not-supported` flags, offline `internal/testutil` servers and size-dropping proxy, conformance tests, and fail-closed startup hybrid self-test (`internal/selftest`).
- **Discovery & Rate-Limited Runner (`M4`, `M8`)**: Line-numbered YAML target inventory loader (`discover.FromFile`), read-only Kubernetes discovery (`discover.FromKubernetes` for Services, Ingresses, Gateway API, and Istio Gateways), and bounded worker pool (`internal/runner`) with per-probe timeouts, namespace allowlist, and 5-minute in-process rate-limit cache.
- **Policy Engine (`M5`)**: Single/multi-document YAML policy loader and pure deterministic evaluator (`internal/policy`) supporting `keyExchange`, `tlsMinVersion`, `allowedGroups`, and `deniedGroups` rules, selector specificity precedence, fail-closed `unknown` handling, and date-stamped waivers.
- **Reports & CycloneDX CBOM (`M6`, `M7`)**: Deterministic sorting, salted SHA-256 hostname/service redaction, `observations.jsonl`, `findings.json`, aligned terminal summary table with fixed wording (`"server selects hybrid for PQ-capable clients"`), exit codes (`0`/`1`/`2`/`3`), and schema-validated CycloneDX 1.7 CBOM emission (`internal/cbom`).
- **CLI Integration (`cli`)**: `cagility version` and `cagility verify` commands (`internal/cli`) with end-to-end tests covering all exit codes, redaction consistency, `--skip-selftest` warning, and 100-target scale verification.
