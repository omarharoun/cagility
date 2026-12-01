# Crypto-agility platform: spec and architecture

Dec 1, 2026 · Robin

## Overview

The product shows an organization which of its connections are actually post-quantum protected, and changes cryptography by policy instead of by code. The first release is a read-only verifier for Kubernetes clusters.

### Problem

- Most organizations cannot list the cryptography they run, where it runs, or which data it protects.
- Enabling a post-quantum group in configuration does not prove it was used. A peer without support silently negotiates classical X25519, and a stored mesh config may not be active in the data plane.
- Changing an algorithm today means editing each tool separately: mesh, OpenSSL policy, application code. The HAWK result showed a candidate algorithm can lose half its security margin within days, so swaps must become routine.

### Positioning

The platform sits above existing building blocks and does not replace them. OpenSSL 3.5 and the PQCA libraries supply algorithms, CBOMkit supplies source and image scanning, and CycloneDX CBOM supplies the data format. The platform adds what they lack: live verification, a policy layer, and adapters that enforce policy across tools.

### Success metrics (proposed targets)

| Metric | Target | Measured how |
| --- | --- | --- |
| Time to first report | Under 15 minutes from install | Scripted install on a reference 50-service cluster |
| False "PQ-protected" results | Zero | Acceptance tests in the verifier specification, run in CI |
| Endpoint coverage | At least 95% of reachable TLS endpoints | Reference cluster with a known inventory |
| Policy change to verified rollout | One pull request | Ingress key-exchange change on Istio |

## Users and use cases

Three personas use the product, and each release targets one use case more than the others.

| Persona | Goal | Core need |
| --- | --- | --- |
| Platform engineer | Roll out hybrid key exchange without outages | Verification, dry-run, rollback |
| Security lead | Report readiness against federal deadlines and customer contracts | Inventory, evidence, risk ranking |
| Application security engineer | Find and replace hardcoded algorithms | Code findings, pull requests, policy as code |

Core use cases, in release order:

1. Verify: which in-cluster and ingress TLS endpoints negotiate a hybrid post-quantum group, and which fall back to classical.
2. Inventory: merge live findings with CBOMkit output into one CycloneDX CBOM.
3. Enforce: require hybrid key exchange for tier-1 services, then plan, apply and verify the change.
4. Swap: retire an algorithm everywhere, with an impact simulation and a staged rollout.

## Scope and principles

Version 1 covers TLS 1.3 key exchange for Kubernetes-hosted traffic and stops there.

### In scope

- Ingress, service-mesh and in-cluster service TLS.
- A CycloneDX CBOM inventory built from probes plus imported CBOMkit output.
- Policy evaluation and a planner for key-exchange groups.
- Adapters for Istio and Envoy, OpenSSL and system crypto policies, and a pull-request bot.

### Non-goals

- New cryptographic algorithms or implementations.
- Certificate and signature migration. The verifier reports certificate algorithms but does not change them.
- Protocols other than TLS (SSH, IPsec, VPN) and data at rest.
- Changing live configuration without an explicit apply.

### Design principles

1. Never claim protection without proof. A connection is "PQ-protected" only if a handshake was observed negotiating a hybrid group.
2. Unknown stays unknown. A failed or partial probe is reported as unknown, never as OK.
3. Read-only by default. Writes need an explicit apply step and an approver.
4. Wrap, don't write crypto. Use OpenSSL, Go `crypto/tls` and PQCA libraries.
5. Standard formats first: CycloneDX CBOM and Kubernetes custom resources.
6. Every change is reversible. An adapter without rollback does not ship.

## System architecture

Four layers turn discovery into verified change: inputs feed one CBOM inventory, the planner decides, adapters apply, and the verifier checks the result.

Discovery feeds one inventory, and every change is re-probed (highlighted: the verifier, which is the MVP and the first release v0.1):

- Layer 1 (Inputs):
  - Kubernetes API: Finds Services, Ingresses, Gateways and mesh servers
  - CBOMkit import: Code and container findings as CycloneDX CBOM
  - Verifier probes (v0.1 MVP): Handshakes in three modes; records the negotiated group
- Layer 2 (Inventory):
  - CBOM inventory: Observations and findings stored as one CycloneDX CBOM, in custom resources or JSON Lines files
- Layer 3 (Policy & Planner):
  - Policy and planner: Rules turn observations into pass, fail, unknown or waived findings; the planner orders failing findings into waves, with prechecks and rollback
- Layer 4 (Adapters):
  - `istio` (Gateway and mesh TLS, Release v0.3)
  - `consul` (Mesh and agent TLS, Release v0.3)
  - `openssl-policy` (Host crypto defaults, Release v0.4)
  - `pr-bot` (Code changes by PR, Release v0.5)
- Feedback loop: Every apply is followed by a re-probe; a failed check rolls back.

Adapters are the only writers. The verifier is both the first input and the final check, so a change counts as done only when a re-probe shows the intended group.

### Components

| Component | Responsibility | Runs as |
| --- | --- | --- |
| Target discovery | Lists TLS targets from the Kubernetes API and `ProbeTarget` resources | Library inside the verifier |
| Prober | Performs handshakes in three modes and emits observations | CLI, or pods managed by the operator |
| Importer | Reads CBOMkit CycloneDX output and maps assets into the inventory | Library, `cagility import` |
| Inventory store | Holds observations, findings and the merged CBOM | Custom resources or JSON Lines files |
| Policy engine | Evaluates policies and writes findings; deterministic | Library |
| Planner | Builds ordered, reversible plans with prechecks | Library, `cagility plan` |
| Adapters | Discover, plan, apply and rollback for one tool each | Compiled-in packages, gRPC plugins later |
| Operator | Schedules probes and reconciles resources in a cluster | Kubernetes Deployment |

### Deployment modes

- CLI mode: one binary and local files, used in CI and for first runs.
- Cluster mode: an operator Deployment, probe pods, and the custom resources `ProbeTarget`, `Observation`, `Finding`, `Policy` and `Plan`.
- Control plane (commercial): aggregates many clusters over an outbound-only connection.

## Data model

The inventory is a CycloneDX CBOM, and the platform adds three objects around it: `Observation`, `Finding` and `Policy`. In cluster mode they are Kubernetes custom resources; in CLI mode they are JSON Lines files.

### Observation

One observation records one probe result against one target.

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Stable hash of target, probe mode and time bucket |
| `target` | object | `host`, `port`, `sni`, and `namespace` / `service` when known |
| `probeMode` | enum | `pq-offered`, `pq-only`, `classical-only` |
| `tlsVersion` | string | For example `1.3` |
| `negotiatedGroup` | object | `name` and IANA `codepoint`, for example `X25519MLKEM768` and `0x11EC` |
| `cipherSuite` | string | As reported by the TLS stack |
| `certAlgorithm` | string | Key type and signature algorithm of the leaf certificate |
| `outcome` | enum | `negotiated-hybrid`, `negotiated-classical`, `handshake-failed`, `unreachable`, `unknown` |
| `observedAt` | timestamp | RFC 3339, UTC |
| `probeVersion` | string | Verifier version and Go version used |
| `error` | string | Present only on failure; never contains secrets |

### Finding

A finding joins an observation with a policy rule. Fields: `id`, `observationId`, `policyId`, `ruleId`, `status` (`pass`, `fail`, `unknown`, `waived`), `severity`, `reason` (one sentence), and an optional `remediationRef` pointing at a planner step.

### CBOM mapping

- Each probed endpoint becomes a CycloneDX `service`.
- Each distinct TLS version becomes a `cryptographic-asset` with `assetType: protocol` and `protocolProperties` (`type: tls`, `version`, `cipherSuites`).
- Each distinct negotiated group and certificate algorithm becomes a `cryptographic-asset` with `assetType: algorithm`, with `nistQuantumSecurityLevel` set where CycloneDX 1.7 defines it.
- Dependency edges link service to protocol to algorithms.
- Platform-specific fields use `properties` with the prefix `cagility:`.
- CI validates every emitted CBOM against the published CycloneDX schema, including the `primitive` enum values.

## Verifier specification (MVP)

The verifier is a Go program that opens TLS 1.3 handshakes to each target, records which key-exchange group the server selects, and classifies the result. It ships first as a CLI and later as a Kubernetes operator. The working name is `cagility`.

### Probe modes

| Mode | Groups the client offers | What it shows |
| --- | --- | --- |
| `pq-offered` | `X25519MLKEM768` first, then `X25519`, `P-256` | Which group the server selects for a PQ-capable client |
| `pq-only` | `X25519MLKEM768` only | Whether the server supports hybrid at all (handshake fails if not) |
| `classical-only` | `X25519`, `P-256` | Whether classical clients still connect |

### Classification rules

| Outcome | Condition |
| --- | --- |
| `negotiated-hybrid` | `pq-offered` handshake completes and the negotiated group is hybrid: `0x11EC` `X25519MLKEM768`, `0x11EB` `SecP256r1MLKEM768` or `0x11ED` `SecP384r1MLKEM1024` |
| `negotiated-classical` | Handshake completes with any other group |
| `handshake-failed` | TCP connects but the handshake errors. If `pq-offered` fails and `classical-only` succeeds, set the flag `possible-clienthello-size-issue` |
| `unreachable` | TCP connection fails or times out |
| `unknown` | Not TLS, needs STARTTLS, or the TLS stack did not report a group |

The probe reports what the server does for the verifier's client. It does not prove that every real client uses the same group, because each client's library and settings matter. Reports therefore say "server selects hybrid for PQ-capable clients", never "traffic is quantum-safe". Passive confirmation from live traffic is a phase 2 item.

### Implementation notes

- Use Go `crypto/tls`: set `Config.CurvePreferences` per mode and read `ConnectionState.CurveID` after the handshake.
- Pin a Go version whose `ConnectionState` exposes `CurveID`, and run a startup self-test against a known hybrid server. If the field comes back zero, the verifier exits with an error instead of guessing.
- Send no application data after the handshake and close with a clean alert.
- Defaults: 5 second timeout, concurrency 10, one probe per target and mode per 5 minutes, namespace allowlist.

### Target discovery (Kubernetes mode)

1. Services and Ingress or Gateway API resources that expose TLS ports (by port name, `appProtocol` or annotation).
2. Istio `Gateway` servers with a TLS mode set.
3. A probe pod placed in the mesh, to reach workload-to-workload paths that outside probes cannot.
4. Explicit `ProbeTarget` resources, or `--targets file.yaml` in CLI mode.

### Interface

```
cagility verify --targets targets.yaml --policy policy.yaml --out ./out
cagility verify --kube-context prod --namespaces payments,edge
```

Outputs: `observations.jsonl`, `findings.json`, `cbom.json` (CycloneDX) and a terminal summary table. Exit code 0 means all findings pass, 1 means at least one fail, 2 means unknown results under `--strict`, and 3 means a usage or internal error.

### Acceptance tests

| # | Scenario | Expected result |
| --- | --- | --- |
| 1 | Local Go server with hybrid enabled | `negotiated-hybrid`, codepoint `0x11EC` |
| 2 | Server restricted to `X25519` | `negotiated-classical` |
| 3 | Server that drops oversized ClientHellos | `handshake-failed` with the size flag, and `classical-only` succeeds |
| 4 | Closed port, and a non-TLS port | `unreachable`, and `unknown` |
| 5 | Self-test with a stubbed zero `CurveID` | Verifier exits non-zero |
| 6 | Emitted `cbom.json` | Validates against the CycloneDX schema |
| 7 | 100 targets, concurrency 10, laptop | Finishes in under 2 minutes |

## Policy engine and planner

Policies are YAML documents that assign requirements to groups of targets. The engine turns observations into findings, and the planner turns failing findings into reversible change steps.

### Policy schema

```yaml
apiVersion: cagility.example/v1alpha1
kind: Policy
metadata:
  name: tier1-hybrid-kex
spec:
  selector:
    namespaces: [payments, edge]
    labels: { tier: "1" }
  rules:
    - id: kex-hybrid-required
      require: { keyExchange: hybrid }
      severity: high
    - id: tls-min-version
      require: { tlsMinVersion: "1.3" }
      severity: medium
  waivers:
    - rule: kex-hybrid-required
      target: legacy-billing.payments.svc:8443
      reason: "Vendor appliance, ticket SEC-1234"
      expires: 2027-03-31
```

### Evaluation rules

- A policy applies to every observation its selector matches. When several policies match, the most specific selector wins.
- Version 1 rule types: `keyExchange` (`hybrid` or `classical-allowed`), `tlsMinVersion`, `allowedGroups`, `deniedGroups`.
- An `unknown` or `handshake-failed` outcome yields status `unknown`, never `pass`.
- A waiver needs a reason and an expiry date. After expiry the finding returns to `fail`.
- Evaluation is pure: the same observations and policy always produce the same findings.

### Planner

The planner takes failing findings plus the current adapter state and produces an ordered plan. Each step names an adapter, a target, a diff, a risk level, a precheck and a rollback.

1. Waves: non-production namespaces first, then production in small batches.
2. Precheck: confirm the proxy build recognizes the group, and probe dependencies in `pq-only` mode to confirm peers can complete the handshake.
3. Keep fallback: write `X25519MLKEM768,X25519` unless the policy forbids classical.
4. Postcheck: re-probe after apply. Success means the outcome is `negotiated-hybrid` and no new handshake failures appear. Otherwise roll back automatically.
5. Ranking: order targets by data confidentiality lifetime first, then exposure (external before internal). The lifetime comes from a `cagility.example/data-lifetime` label.

### Swap simulation (v0.4)

Given "retire group G", the planner probes each target with an offer that excludes G and lists targets that fail to connect. This needs no configuration change, so it is safe to run in production.

## Adapter specification

An adapter is a plugin that reads and changes one tool's cryptographic configuration through four operations: discover, plan, apply and rollback. Adapters never call each other; the planner orchestrates them. In v1 adapters are compiled-in Go packages, with a gRPC plugin protocol planned later.

```go
type Adapter interface {
    Name() string
    Discover(ctx context.Context, scope Scope) ([]Asset, error)
    Plan(ctx context.Context, desired Desired) (Plan, error)   // pure, no writes
    Apply(ctx context.Context, plan Plan) (Receipt, error)     // idempotent
    Rollback(ctx context.Context, r Receipt) error             // restores prior state
}
```

### Contract

- `Plan` is pure and must not write anywhere.
- `Apply` is idempotent, and its `Receipt` stores the previous state exactly.
- `Rollback` restores the receipt's state, and a test proves the round trip.
- Apply has two modes. `pr` (default) opens a pull request against the repository that owns the manifest. `direct` patches the cluster and needs an explicit flag and an approver.
- A compatibility file `compat.yaml` lists known-good versions of Envoy, Istio, Consul, OpenSSL and Go per group. The planner refuses unknown versions unless told otherwise.

### First adapters

| Adapter | Controls | Mechanism | Release |
| --- | --- | --- | --- |
| `istio` | Gateway and external TLS, then in-mesh TLS | `meshConfig.tlsDefaults.ecdhCurves` for gateway and external TLS; the control-plane PQC compliance policy for in-mesh traffic (confirm per Istio version) | v0.3 |
| `consul` | Mesh and agent TLS | `spec.tls.incoming.ecdhCurves` and `outgoing.ecdhCurves` on the Mesh resource; `tls_ecdh_curves` for agents; precheck that the Envoy build recognizes the group | v0.3 |
| `openssl-policy` | Host and library defaults | Emits `update-crypto-policies` and OpenSSL Groups changes as a reviewable patch or Ansible snippet; no direct apply | v0.4 |
| `pr-bot` | Hardcoded group lists in code | Reads CBOM code findings and opens pull requests that change `CurvePreferences` and equivalents | v0.5 |

## Security, privacy and trust

The verifier handles no secrets and sends no application data. The only write path is the apply step, and it needs explicit approval.

- Probe safety: handshake only, rate limited, namespace allowlist. The probe's source address is documented so security teams can allowlist it.
- Data handled: hostnames, ports, TLS parameters and certificate metadata. No private keys and no traffic content.
- Sensitivity: a CBOM reveals internal topology, so treat it as confidential. The flag `--redact-hostnames` hashes names in exports.
- Kubernetes RBAC: the verifier needs read access to Services, Ingresses, Gateways, Namespaces and Pods, plus create and delete rights for its own probe pods. Adapters in `direct` mode use a separate service account with narrow patch rights, disabled by default.
- Supply chain: pinned dependencies, reproducible builds, signed releases, and an SBOM and CBOM published for the tool itself.
- Result trust: startup self-test, a conformance matrix in CI, and `probeVersion` on every observation. The verifier warns when its Go or proxy version falls outside `compat.yaml`.
- Cryptography: none of its own. The verifier is a TLS client and does not protect data, so FIPS-validated operation is out of scope for v1.
- Disclosure: a `SECURITY.md` with a private reporting address before the first public release.

## Packaging and open-core split

Everything needed to find and prove the problem is open source under Apache-2.0. What large teams need to run it across many clusters, with audit trails, is paid.

| Area | Open source | Commercial |
| --- | --- | --- |
| Verification | CLI, probe library, single-cluster operator | Scheduled scans across many clusters, history and trends |
| Inventory | CBOM emitter and importer | Cross-cluster inventory, search and export |
| Policy | Schema, evaluator, planner for one cluster | Org-wide policy hierarchy, approval workflows |
| Enforcement | Adapters, pull-request mode | Managed rollout waves, scheduled rollback windows |
| Governance | None | SSO and roles, audit log, evidence reports mapped to federal migration deadlines |
| Support | Community | Support agreements and a maintained compatibility feed |

### Distribution

- Static Go binary for Linux and macOS (amd64, arm64).
- Distroless container image and a Helm chart.
- A GitHub Action that runs the verifier in CI against preview environments.

### Governance

- DCO sign-off for contributions, public roadmap, and a documented adapter contribution guide.
- Upstream fixes to CBOMkit, Istio and Consul documentation when the verifier finds gaps.
- Open question: price per cluster or per verified endpoint. Test both in customer interviews.

## Roadmap and milestones

Five releases ship in order, and each must pass its gate before the next one starts. Durations stay open until the design-partner phase shows how long real clusters take to onboard.

1. **v0.1 Verifier**: Probes, classification, report and CBOM output
   - Gate: acceptance tests 1 to 7 pass, and three design partners have run it
2. **v0.2 Inventory**: Import CBOMkit output and merge into one CBOM
   - Gate: the merged CBOM validates against the schema, with no duplicate assets
3. **v0.3 Enforce**: Policy engine, planner, istio and consul adapters
   - Gate: apply, re-probe and rollback work end to end on a test cluster
4. **v0.4 Swap**: Swap simulation and the openssl-policy adapter
   - Gate: simulation predicts the failures of a real swap on a test cluster
5. **v0.5 Code**: `pr-bot` opens pull requests for hardcoded groups
   - Gate: generated pull requests pass CI in the target repositories

The first gate matters most: if design partners learn nothing from the verifier, the policy and adapter work does not start.

## Risks and validation

The biggest product risk is overclaiming: a server-side probe can be mistaken for proof that all traffic is protected.

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Probe measures the server, not each client | False sense of safety | Fixed report wording, `unknown` by default, passive confirmation in phase 2 |
| Hybrid key shares enlarge the ClientHello and some middleboxes drop it | Outages during rollout | Size-issue flag, `classical-only` comparison probe, keep classical fallback |
| Proxy build does not recognize the group | Config accepted but inactive | `compat.yaml`, precheck, postcheck re-probe |
| Cloud and mesh vendors ship free verification | Weaker differentiation | Compete on cross-tool policy, evidence and rollback; open-core adoption |
| Group codepoints and standards change | Stale classification | Data-driven group registry file, updated by release |
| FIPS mode limits PQC in some platforms | Regulated buyers blocked | Document limits, target validated-module users after v0.3 |
| Long enterprise sales cycles | Slow revenue | Free verifier as entry point, tie reports to federal deadlines |
| Credibility of a new security tool | Low trust | Cryptographer advisor, published methodology, signed releases |

### Validation plan

1. Interview 20 platform and security leads to confirm where migration stalls.
2. Run the verifier with three design partners on real clusters and compare against what they believed.
3. Proceed to policy and adapters only if at least two partners find a gap they did not know about.

### Open questions

- Istio or Consul first? Istio likely has the larger user base.
- Passive confirmation: Envoy telemetry, access logs, or eBPF?
- Which compliance frameworks do buyers ask for first?

## Appendix

### TLS key-exchange group codepoints

Values as listed in the IETF hybrid key agreement document and in Go's `crypto/tls`.

| Group | Decimal | Hex | Hybrid |
| --- | --- | --- | --- |
| `X25519` | 29 | `0x001D` | No |
| `P-256` (`CurveP256`) | 23 | `0x0017` | No |
| `X25519MLKEM768` | 4588 | `0x11EC` | Yes |
| `SecP256r1MLKEM768` | 4587 | `0x11EB` | Yes |
| `SecP384r1MLKEM1024` | 4589 | `0x11ED` | Yes |

The group registry ships as a data file so new codepoints need no code change.

### Glossary

- **Hybrid key exchange**: combines a classical exchange (X25519) with a post-quantum KEM (ML-KEM-768), so an attacker must break both.
- **CBOM**: Cryptography Bill of Materials, a CycloneDX extension that inventories cryptographic assets.
- **Crypto-agility**: the ability to change algorithms by configuration and policy instead of by code rewrite.
- **Harvest now, decrypt later**: recording encrypted traffic today to decrypt it once quantum computers exist.

### References

- RFC 10024: PQ/T hybrid key agreement for TLS 1.3
- Go `crypto/tls` source
- OpenSSL group configuration manual
- CycloneDX cryptographic protocol use case
- CBOMkit overview
- Consul post-quantum TLS guide
- OpenShift Service Mesh 3.3 post-quantum support
- PQ Code Package

Source pages were reviewed through search results on 2026-12-01. Confirm API details against current releases before building.
