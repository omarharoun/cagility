# cagility

`cagility` is an open-source read-only TLS 1.3 key-exchange verifier. It probes TLS endpoints, records which key-exchange group the server selects for PQ-capable clients, evaluates policies, and emits reports and CycloneDX CBOMs.

> Note: Probe results report whether the **server selects hybrid for PQ-capable clients**. Server-side probes do not prove that every real client negotiates a hybrid group.

## Status

Currently implementing release **v0.1** (verifier CLI). See [docs/SPEC.md](docs/SPEC.md) and [AGENTS.md](AGENTS.md).

## Development

```bash
make build
make check
```
