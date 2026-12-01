# ADR 0002: CycloneDX 1.7 CBOM Schema and Primitive Mappings

- **Status**: Accepted
- **Date**: 2026-12-01

## Context

`cagility` v0.1 emits a CycloneDX Cryptography Bill of Materials (`cbom.json`) from TLS 1.3 probe observations and validates every emitted document in CI against the official CycloneDX JSON schema, including `primitive` enum values and `cryptography-defs.schema.json` enumerations.

`github.com/CycloneDX/cyclonedx-go v0.12.0` supports both CycloneDX `1.6` and `1.7`. We must select a schema version and define deterministic, schema-valid mappings for:

1. Probed endpoints (`service` entries)
2. Observed TLS protocol versions and cipher suites (`cryptographic-asset` with `assetType: protocol`)
3. Observed key-exchange groups—classical, post-quantum/traditional (PQ/T) hybrids, and unknown codepoints (`cryptographic-asset` with `assetType: algorithm`)
4. Leaf certificate signature algorithms (`cryptographic-asset` with `assetType: algorithm`)

## Decision

### 1. Schema version: CycloneDX 1.7

We emit **CycloneDX 1.7** (`SpecVersion1_7`, `$schema: http://cyclonedx.org/schema/bom-1.7.schema.json`) using `github.com/CycloneDX/cyclonedx-go v0.12.0`:

- Matches `docs/SPEC.md` ("with `nistQuantumSecurityLevel` set where CycloneDX 1.7 defines it").
- Uses non-deprecated 1.7 fields such as `ellipticCurve` (instead of deprecated `curve`).
- Validated completely offline in tests using the official published CycloneDX 1.7 schema and its three sub-schemas (`bom-1.7.schema.json`, `cryptography-defs.schema.json`, `jsf-0.82.schema.json`, `spdx.schema.json`) via `github.com/santhosh-tekuri/jsonschema/v6`.

### 2. `primitive` and `cryptography-defs` enum mappings

CycloneDX 1.7 enforces strict enumerations for `algorithmProperties.primitive`, `algorithmProperties.algorithmFamily`, and `algorithmProperties.ellipticCurve`:

| Observed Artifact | `primitive` | `algorithmFamily` | `ellipticCurve` | `nistQuantumSecurityLevel` | Notes |
| --- | --- | --- | --- | --- | --- |
| `X25519` (`0x001D`) | `key-agree` | `ECDH` | `other/Curve25519` | omitted (`0` / unset) | Classical ECDH key agreement |
| `P-256` (`0x0017`) | `key-agree` | `ECDH` | `nist/P-256` | omitted (`0` / unset) | Classical ECDH key agreement |
| `X25519MLKEM768` (`0x11EC`) | `combiner` | omitted | omitted | `3` (from `groups.yaml`) | Combines classical `X25519` + `ML-KEM-768` |
| `SecP256r1MLKEM768` (`0x11EB`) | `combiner` | omitted | omitted | `3` (from `groups.yaml`) | Combines classical `P-256` + `ML-KEM-768` |
| `SecP384r1MLKEM1024` (`0x11ED`) | `combiner` | omitted | omitted | `5` (from `groups.yaml`) | Combines classical `P-384` + `ML-KEM-1024` |
| `unknown-0xNNNN` / unknown group | `unknown` | omitted | omitted | omitted | Fail-closed; never guess |
| `ECDSA-*` leaf cert | `signature` | `ECDSA` | `nist/P-256` / `P-384` / `P-521` when matched | omitted | `cryptoFunctions: [sign, verify]` |
| `Ed25519` / `Ed448` leaf cert | `signature` | `EdDSA` | `other/Ed25519` / `other/Ed448` | omitted | `cryptoFunctions: [sign, verify]` |
| `RSA-*` leaf cert | `signature` | `RSASSA-PSS` or `RSASSA-PKCS1` | omitted | omitted | `cryptography-defs` has no bare `RSA` family; `parameterSetIdentifier` set when bit size is known |
| `ML-DSA-*` / `SLH-DSA-*` leaf cert | `signature` | `ML-DSA` / `SLH-DSA` | omitted | omitted | `cryptoFunctions: [sign, verify]` |
| Unrecognized leaf cert | `unknown` | omitted | omitted | omitted | Fail-closed |

Rationale for `combiner` on hybrid groups:

- CycloneDX 1.7 `algorithmProperties.primitive` accepts one enum value per component. A PQ/T hybrid TLS key exchange combines a classical key-agreement (`ECDH`) and a post-quantum `kem` (`ML-KEM`) to derive shared keying material; `combiner` is the closest valid CycloneDX 1.7 enum value for a composite construction combining two primitives.
- `cryptography-defs.schema.json` enumerates individual families (`ECDH`, `ML-KEM`) and curves rather than hybrid pairs, so `algorithmFamily` and `ellipticCurve` are omitted on composite hybrid algorithm assets while the exact component list is preserved in `cagility:components` (e.g., `X25519,ML-KEM-768`).

### 3. Dependency graph and `cagility:` properties

- Each distinct probed endpoint maps to one `service` with `bom-ref`, `name`, `endpoints` (`tls://host:port` as a valid IRI reference), and `cagility:` properties (`cagility:namespace`, `cagility:service`, `cagility:sni`, `cagility:outcome`, `cagility:probeMode`, `cagility:flag`, `cagility:error`, and `cagility:note: "server selects hybrid for PQ-capable clients"` on `negotiated-hybrid`).
- Dependency edges link `service` -> `protocol` (`assetType: protocol`, `type: tls`, `version`, `cipherSuites`) -> `algorithm` (`assetType: algorithm`). Leaf algorithm nodes and failed/unreachable services without observed protocols emit empty dependency entries (`{ "ref": "..." }`) as recommended by CycloneDX 1.7.

## Consequences

- Emitted CBOMs validate strictly against the official CycloneDX 1.7 JSON schema offline with zero invented enum values.
- Any new group added to `internal/groups/groups.yaml` maps automatically via its `Hybrid`, `Components`, and `NISTQuantumSecurityLevel` metadata, falling back cleanly to `combiner` (hybrid) or `unknown` (unmapped non-hybrid) without schema failures.
- All outputs avoid overclaiming language (`quantum-safe`, `secure`, `protected`) and adhere to the fixed wording `"server selects hybrid for PQ-capable clients"`.
