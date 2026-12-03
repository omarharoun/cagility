# Security Policy

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

- **Private reporting**: Use [GitHub Private Vulnerability Reporting](https://github.com/omarharoun/cagility/security/advisories/new) on this repository.

When reporting a vulnerability, please include:
- A description of the issue and potential impact.
- Steps to reproduce or a proof of concept.
- The `cagility` version and Go version (`cagility version`).

## Scope and Security Properties (v0.1–v0.5)

- **Read-only by default (`verify`, `swap-simulate`)**: Probing opens TLS 1.3 handshakes only, sends zero application data, closes with a clean `close_notify` alert, and performs read-only Kubernetes discovery (`get` and `list` only) when `--kube` or `--kube-context` is enabled. Both commands run a fail-closed startup hybrid TLS self-test by default.
- **Pure offline planning and inventory (`import`, `plan`)**: `cagility import` merges local CycloneDX CBOM documents offline; `cagility plan` computes deterministic rollout plans without mutating cluster resources, repositories, or host files.
- **Local-only PR mode (`apply --mode pr`, `pr-bot`)**: The default `--mode pr` writes local patches, manifests, `.pmod`/Ansible artifacts, or local git branches (`cagility/pq-curvepreferences`) only. `cagility` never pushes commits to remote repositories and never opens remote pull requests automatically.
- **Explicit dual-guard direct mutation (`apply --mode direct`)**: Direct modification of target configurations or Kubernetes resources is disabled by default and strictly requires **both** `--allow-direct` and `--approve <identity>` (failing closed with exit code `3` if either is omitted). `openssl-policy` unconditionally rejects `--mode direct`. Direct applies support post-apply TLS re-probes with automatic rollback to the exact prior `Receipt` state on failure.
- **No secrets**: `cagility` does not read, log, store, or emit private keys, credentials, tokens, or application traffic content. Error strings omit credentials and full certificates.
- **Topology sensitivity**: Emitted CBOMs, observations, findings, SARIF files, Markdown summaries, and swap-simulation reports reveal internal hostnames and service topology. Pass `--redact-hostnames` before sharing exports externally.
