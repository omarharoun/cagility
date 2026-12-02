# AGENTS.md: instructions for coding agents working on `cagility`

`cagility` is an open-source tool that verifies whether TLS 1.3 servers actually select post-quantum hybrid
key exchange on the wire ("server selects hybrid for PQ-capable clients"), and changes cryptography by
policy instead of by code.
This file is the source of truth for how to work in this repository. Read it fully before changing anything.

## 1. Mission and current scope

- Implemented scope: **v0.1 through v0.5** are implemented in this repository with explicit stability tiers:
  - **Stable (`v0.1`)**: `cagility verify` — read-only TLS 1.3 handshake prober, policy evaluator, CycloneDX 1.7 CBOM emitter, SARIF 2.1.0 and Markdown reporting, and read-only Kubernetes discovery.
  - **Beta (`v0.2`, `v0.4`)**: `cagility import` (CBOMkit 1.6/1.7 merge) and `cagility swap-simulate` (read-only ClientHello group-retirement simulation).
  - **Experimental (`v0.3`, `v0.4`, `v0.5`)**: `cagility plan`, `cagility apply`, `cagility rollback`, and adapters (`istio`, `consul`, `openssl-policy`, `pr-bot`). `--mode pr` writes local patches/manifests or local git branches only; `--mode direct` strictly requires both `--allow-direct` and `--approve`.
- Out-of-scope items (cluster operator, in-mesh probe pods, `ProbeTarget` CRDs, remote PR pushing, commercial control plane) remain **out of scope until explicitly approved by the human owner**. Do not scaffold them "just in case".
- The full spec is in `docs/SPEC.md`. If this file and the spec disagree, stop and ask.

## 2. Non-negotiable rules

1. **Never claim protection without proof.** A target is reported as `negotiated-hybrid` only when a
   completed handshake reported a hybrid group. Anything else is `negotiated-classical`, `handshake-failed`,
   `unreachable` or `unknown`. Unknown stays unknown. Never round up.
2. **Report wording is fixed.** Say "server selects hybrid for PQ-capable clients". Never describe a target
   as "quantum-safe", "secure" or "protected" in output, docs or tests. A wording change needs human approval.
3. **No custom cryptography.** Use Go `crypto/tls` and the standard library only. No hand-written key
   exchange, no vendored crypto, no cgo.
4. **Read-only by default.** v0.1 performs handshakes and reads the Kubernetes API (list and get only).
   It never writes to a cluster, never sends application data, and closes connections with a clean alert.
5. **No secrets.** Do not read, log, store or emit private keys, tokens or traffic content. Error strings
   must not include credentials or full certificates.
6. **Minimal dependencies.** Every new dependency needs a one-line justification in the PR description. Prefer
   the standard library. Pin versions. Run `govulncheck` before adding any.
7. **Fail closed.** If the TLS stack does not report a group, the result is `unknown`, and the startup
   self-test (section 6.3) exits non-zero.
8. **Do not weaken tests to make them pass.** If a test is wrong, explain why in the PR and fix it explicitly.

## 3. Tech stack

| Concern | Choice |
| --- | --- |
| Language | Go. Pin one version in `go.mod` and CI. It must expose `tls.ConnectionState.CurveID` and the constants `tls.X25519MLKEM768`, `tls.SecP256r1MLKEM768`, `tls.SecP384r1MLKEM1024`. Verify with the self-test. |
| CLI | `github.com/spf13/cobra` |
| Config and policy | `sigs.k8s.io/yaml` (YAML to JSON to structs) |
| Kubernetes | `k8s.io/client-go`, read-only discovery, behind the `--kube-context` flag |
| CBOM | `github.com/CycloneDX/cyclonedx-go`. First confirm it supports `cryptoProperties` for the CycloneDX version you emit. If not, emit JSON from your own structs and validate against the official CycloneDX JSON schema in tests |
| Logging | `log/slog`, JSON handler, no global loggers |
| Tests | Standard `testing`, table-driven, `github.com/google/go-cmp` for diffs, golden files in `testdata/golden` |
| Lint | `golangci-lint` (govet, staticcheck, errcheck, gosec, revive), `govulncheck` |
| License | Apache-2.0, SPDX header on every Go file |

## 4. Repository layout

```
cagility/
  AGENTS.md  README.md  LICENSE  SECURITY.md  CHANGELOG.md  Makefile  go.mod
  cmd/cagility/main.go          # thin: calls internal/cli
  internal/
    cli/          # cobra commands: verify (v0.1); import, plan, apply later
    model/        # Target, Observation, Finding types and JSON tags
    groups/       # registry loaded from groups.yaml (embedded)
    probe/        # modes, handshake, classification, flags
    selftest/     # startup self-test
    discover/     # targets file loader; Kubernetes discovery
    policy/       # schema, loader, evaluator, waivers
    report/       # terminal table, observations.jsonl, findings.json, exit codes
    cbom/         # CycloneDX emission and schema validation
    testutil/     # test TLS servers, size-dropping proxy, cert generation
  testdata/       # golden files, sample policies, sample targets
  docs/           # SPEC.md, adr/NNNN-title.md
  .github/workflows/ci.yml
```

Rules: `internal/` only, no public Go API in v0.1. No package may import `cli`. `model` imports nothing
internal. Keep packages small and acyclic.

## 5. Commands (create the Makefile first)

```
make build         # go build ./... into ./bin/cagility
make test          # go test -race -count=1 ./...
make lint          # golangci-lint run
make vuln          # govulncheck ./...
make conformance   # go test -tags conformance ./internal/probe/...
make check         # lint + vuln + test + conformance; must pass before every commit
```

CI runs `make check` on Linux and macOS for every pull request.

## 6. Release v0.1: work breakdown

Work in this order. One pull request per item, small and reviewable. Each item lists its acceptance
criteria. Do not move on until they pass.

### M0. Scaffolding
- Module, Makefile, CI workflow, license, `SECURITY.md` (private reporting address left as a TODO for the human),
  `docs/adr/0001-record-decisions.md`, copy of the spec at `docs/SPEC.md`.
- Done when: `make check` passes on an empty `main` that prints the version.

### M1. Model and group registry
- `model`: `Target{Host, Port, SNI, Namespace, Service}`, `Observation`, `Finding` with exactly the fields in
  the spec (section "Data model"). JSON tags use the spec's camelCase names.
- `groups`: embedded `groups.yaml` with name, decimal codepoint, hex, `hybrid` bool, components. Include:
  `X25519` 29 (0x001D) classical, `P-256` 23 (0x0017) classical, `X25519MLKEM768` 4588 (0x11EC) hybrid,
  `SecP256r1MLKEM768` 4587 (0x11EB) hybrid, `SecP384r1MLKEM1024` 4589 (0x11ED) hybrid.
  Unknown codepoints map to name `unknown-0xNNNN`, hybrid `false`, and outcome `unknown` upstream.
- Done when: round-trip JSON golden tests pass, and a test fails if a codepoint appears twice.

### M2. Prober and classification (spec acceptance tests 1 to 4)
- `probe.Run(ctx, target, mode) (model.Observation, error)` with modes `pq-offered`, `pq-only`,
  `classical-only`.
- Config per mode (set `ServerName` from the target SNI, `MinVersion: tls.VersionTLS13`):
  - `pq-offered`: `CurvePreferences = {X25519MLKEM768, X25519, CurveP256}`
  - `pq-only`: `{X25519MLKEM768}`
  - `classical-only`: `{X25519, CurveP256}`
- Read the group from `ConnectionState.CurveID` after the handshake; look it up in the registry.
- Probes inspect posture, not identity, so set `InsecureSkipVerify: true` with a code comment and a
  `//nolint:gosec` that explains why. Record the leaf certificate's key type and signature algorithm in
  `certAlgorithm`. Trust validation is out of scope for v0.1.
- Classification exactly as in the spec table. Add flag `possible-clienthello-size-issue` when `pq-offered`
  fails and `classical-only` succeeds for the same target. Add flag `tls13-not-supported` when the error
  indicates the server does not speak TLS 1.3.
- Timeouts come from `context`. Default 5 seconds. Close with a clean alert, never write application data.
- Test fixtures in `testutil`: a TLS server factory with configurable `CurvePreferences` and a self-signed
  certificate generated in-process, and a **size-dropping proxy** that reads the first TLS record header and
  closes the connection when the record is larger than a configurable threshold.
- Done when tests 1 to 4 from the spec pass under `-race`, and tests run offline.

### M3. Startup self-test (spec acceptance test 5)
- `selftest.Run()` starts an in-process hybrid server, probes it in `pq-offered` mode, and requires group
  `X25519MLKEM768`. If the result is anything else, or `CurveID` is zero, return an error.
- `verify` calls it first and exits with code 3 on failure. Provide `--skip-selftest` for debugging only,
  and print a warning when used.
- Done when a test with a stubbed zero `CurveID` makes the command exit non-zero.

### M4. Targets, concurrency and limits (spec acceptance test 7)
- `discover.FromFile(path)`: YAML list of `{host, port, sni?, namespace?, service?}`. Validate and report
  every error with its line.
- Worker pool, default concurrency 10, one probe per target and mode per 5 minutes (in-process cache keyed
  by target and mode), per-probe timeout 5 seconds, optional `--namespaces` allowlist.
- Done when 100 local targets finish in under 2 minutes at concurrency 10 on a laptop, and a test proves
  the rate limit and cancellation via `context`.

### M5. Policy evaluator
- Schema from the spec: `selector` (namespaces, labels), `rules`, `waivers`. Rule types: `keyExchange`
  (`hybrid`, `classical-allowed`), `tlsMinVersion`, `allowedGroups`, `deniedGroups`.
- Evaluation is pure and deterministic. `unknown` and `handshake-failed` produce status `unknown`. A waiver
  needs `reason` and `expires`; after expiry the finding returns to `fail`. Most specific selector wins.
- Done when a table-driven test covers every rule type, waiver expiry (inject the clock), and selector
  precedence.

### M6. Reports and exit codes
- Outputs: `observations.jsonl`, `findings.json`, terminal table. Stable ordering (sort by target, then
  mode) so golden files do not flap.
- Exit codes: 0 all findings pass, 1 at least one fail, 2 unknown results under `--strict`, 3 usage or
  internal error.
- `--redact-hostnames` replaces hostnames with a salted hash in all outputs.
- Done when golden-file tests cover each exit code and the redaction flag.

### M7. CBOM emission (spec acceptance test 6)
- Map observations to CycloneDX as in the spec: endpoint to `service`, TLS to `cryptographic-asset` with
  `assetType: protocol` and `protocolProperties`, groups and certificate algorithms to `assetType: algorithm`.
  Dependency edges service to protocol to algorithms. Extra fields use `properties` with prefix `cagility:`.
- Validate the output against the official CycloneDX JSON schema in a test, including `primitive` enum values.
  If a value is not valid in the schema version you emit, do not invent one: use the closest valid value and
  note it in an ADR.
- Done when `cbom.json` validates and a golden file covers hybrid, classical and failed targets.

### M8. Kubernetes discovery (read-only)
- `--kube-context` lists Services, Ingresses, Gateway API resources and Istio `Gateway` servers that expose
  TLS, and turns them into targets. Use `list` and `get` only; document the RBAC in `README.md`.
- Use `fake` clients for tests. No live cluster is required to run `make check`.
- Probe pods inside the mesh, `ProbeTarget` resources and the operator are out of scope for v0.1.
- Done when discovery tests cover port name, `appProtocol` and annotation detection.

### M9. Release hardening
- `README.md` quick start, a sample policy, `CHANGELOG.md`, signed release workflow, SBOM generation.
- Done when a fresh clone builds and `cagility verify --targets testdata/targets.yaml` works end to end.

## 7. CLI contract (v0.1)

```
cagility verify --targets targets.yaml --policy policy.yaml --out ./out [--strict] [--redact-hostnames]
cagility verify --kube-context prod --namespaces payments,edge --policy policy.yaml --out ./out
cagility version
```

## 8. Coding standards

- Idiomatic Go. `context.Context` first parameter on anything that blocks. Wrap errors with `%w`.
- No global mutable state. Inject clocks, randomness and network dialers so tests are deterministic.
- Table-driven tests with descriptive names. Tests must run without network access beyond localhost.
- Exported identifiers and packages have doc comments. Comments explain why, not what.
- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`). One logical change per commit.
- Update `CHANGELOG.md` and `docs/` when behavior changes.

## 9. Working method

1. Read the relevant spec section and the milestone before writing code. State your plan in the PR description.
2. Write the failing test first when the acceptance criteria are testable.
3. Run `make check` before every commit. Do not commit with failures.
4. Keep PRs under about 400 changed lines where possible. Split larger work.
5. After each milestone, summarize what changed, what was verified, and anything you could not verify.

## 10. Stop and ask the human before

- Changing report wording, the classification rules, the exit codes, or the data model fields.
- Adding a dependency, using cgo, or raising the Go version.
- Sending any traffic to hosts other than the configured targets, or adding telemetry of any kind.
- Writing to a cluster, a file outside `--out`, or a repository.
- Starting any milestone beyond M9, or any item listed as out of scope.
- Anything in the spec that seems ambiguous, contradictory or unsafe.

## 11. Release roadmap and stability status

| Release | Content | Status / Tier | Validation gate |
| --- | --- | --- | --- |
| v0.1 | Verifier (`verify`), policy engine, CycloneDX 1.7 CBOM, SARIF/Markdown, K8s read-only discovery | Implemented (**Stable**) | Acceptance tests 1–7 pass; design-partner cluster verification |
| v0.2 | Import CBOMkit output and merge into one CycloneDX 1.7 CBOM (`import`) | Implemented (**Beta**) | Merged CBOM validates with no duplicate assets |
| v0.3 | Planner, `istio` and `consul` adapters (`plan`, `apply`, `rollback`) | Implemented (**Experimental**) | Apply, re-probe and rollback proven on a live test cluster |
| v0.4 | Swap simulation (`swap-simulate`, **Beta**), `openssl-policy` adapter (**Experimental**) | Implemented (**Beta / Experimental**) | Simulation predicts the failures of a real swap |
| v0.5 | `pr-bot` local branch/patch remediation | Implemented (**Experimental**) | Generated patches/branches pass CI in target repositories |
