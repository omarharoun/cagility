# Security Policy

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

- **Private reporting address**: `TODO: replace with maintainer security contact email before first public release`

When reporting a vulnerability, please include:
- A description of the issue and potential impact.
- Steps to reproduce or a proof of concept.
- The `cagility` version and Go version (`cagility version`).

## Scope and Behavior Notes

- `cagility` v0.1 is a read-only TLS 1.3 handshake verifier.
- It sends no application data, stores no private keys or traffic content, and performs read-only Kubernetes discovery (`list` and `get` only) when `--kube-context` is enabled.
- Emitted CBOMs and observation files reveal internal service topology; use `--redact-hostnames` when sharing exports externally.
