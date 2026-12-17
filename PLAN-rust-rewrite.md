# Plan: rewrite the `cagility` CLI (Go v0.5.0) in Rust

Source: `github.com/omarharoun/cagility@v0.5.0`. It is about 20k lines of Go plus 13k lines of tests.
Target: a new workspace crate, `cagility-cli/`, which builds a binary named `cagility`. It sits next to the existing `cagility` rustls library and reuses it.

## Starting point (audit, 2026-12-16)

### Already built in Rust in New Cagility (carried over, not rewritten)

| Piece | Status | Used by the port for |
|---|---|---|
| `cagility` lib: policy profiles (classic, hybrid, hybrid-strict, pq-only) in one TOML file, rustls client/server configs, `connect`/`accept` | done | Probe and self-test handshakes. One addition: `provider_with_groups` |
| C ABI + C/Python bindings (the Go binding was removed on 2026-12-17) | done | Not touched |
| `cagility-nginx`: check / rewrite / probe / steps for moving nginx onto rustls-libssl | done | Wrapped as a 5th plan adapter (phase 6) |

### Go v0.5.0: done vs missing (measured against its own SPEC.md)

There are no TODOs or stubs in the Go source. Every v0.1–v0.5 milestone is implemented:

- verify, with Kubernetes discovery of Services, Ingress, Gateway API and Istio Gateways
- the policy engine and SARIF/markdown/CBOM output
- import and assess
- swap-simulate
- the planner and orchestrator
- the four adapters: istio, consul, openssl-policy and pr-bot

The spec describes these, but Go does not implement them:

- An operator / cluster mode with the CRDs `ProbeTarget`, `Observation`, `Finding`, `Policy` and `Plan`. Only a Helm CronJob exists.
- `ProbeTarget` discovery, and an in-mesh probe pod.
- gRPC adapter plugins. Adapters are compiled in.
- Passive confirmation from live traffic.
- A multi-cluster control plane and dashboard.
- Remote PRs from pr-bot. It writes local branches only, by design.

### Against the fleet architecture

The target is a sidecar or reverse-proxy controller, a central dashboard, one policy that swaps algorithms everywhere, and migration help.

| Fleet piece | Go has | Rust has | Gap |
|---|---|---|---|
| One policy for all services | An *evaluation* policy: which groups pass, with waivers | An *enforcement* profile that services load | The two formats are not linked |
| Sidecar / reverse proxy | None of its own. It reconfigures Envoy sidecars via istio/consul | Blocking TLS library only | No proxy binary |
| Controller that rolls the policy out | One-shot `plan`/`apply` with waves, postcheck and auto-rollback | None. Each host reads its file at startup | No long-running reconciler |
| Central dashboard | Files only (JSON, SARIF, CBOM, markdown) | None | Fully missing |
| Migration help | verify, assess, import, swap-simulate, 4 adapters | nginx migration tool | Good coverage; nginx not wired into the planner |

## Goal

Same commands, same flags, same exit codes, same output bytes. Where the bytes cannot match, the difference is listed under "Known deviations".

| Command | Go stability | Notes |
|---|---|---|
| `verify` | stable | Probe TLS endpoints, evaluate the policy, output table/json/jsonl/markdown/sarif/cbom; also `--self-test` |
| `assess` | beta | Static crypto inventory from a CBOM/targets file against the algorithm registry |
| `import` | beta | Merge and deduplicate external CBOMs (CBOMkit etc.) into one validated CycloneDX 1.7 BOM |
| `swap-simulate` | beta | What-if: move a group from one tier to another |
| `plan` / `apply` / `rollback` | experimental | Adapters: `openssl-policy`, `istio`, `consul`, `pr-bot` |
| `version`, `completion`, `help` | — | clap + clap_complete |

Exit codes: 0 pass, 1 fail, 2 unknown under `--strict`, 3 usage or internal error. Errors print as `error: <msg>` on stderr.

## Crate layout (one module per Go package)

```
cagility-cli/src/
  main.rs        cli/ (one file per command, plus helpers)
  model.rs       groups.rs (+groups.yaml)   compat.rs (+compat.yaml)
  probe.rs       selftest.rs   runner.rs
  discover/{targets,file,kube}.rs
  policy/{schema,loader,evaluator}.rs
  report/{mod,markdown,sarif,redact,sort,tabwriter}.rs
  cbom/{mod,validate}.rs (+ embedded CycloneDX 1.7 schemas)
  assess/{mod,registry,report}.rs (+algorithms.yaml)
  importer/{load,merge,dedup}.rs
  swap.rs   planner/{types,ranking,planner,execute}.rs
  adapter/{mod,diff,mesh}.rs  adapter/{opensslpolicy,istio,consul,prbot}.rs
  gojson.rs      Go encoding/json compatibility (HTML escaping, time and float formats)
```

The YAML/JSON data files (`groups.yaml`, `compat.yaml`, `algorithms.yaml`, schemas) are copied as-is and embedded with `include_str!`.

## Reusing the existing `cagility` library

- `probe`: rustls `ClientConfig` with a custom `CryptoProvider { kx_groups }`, the same pattern as `cagility::provider()`. The `connect()` helper drives the handshake. Every Go group exists in rustls 0.23 + aws-lc-rs: X25519, P-256, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024.
- The probe skips certificate checks, like Go's `InsecureSkipVerify`. This needs a no-op `ServerCertVerifier`.
- `selftest`: a local server via `cagility::server_config` + `accept`, with an rcgen certificate.
- Small additions to the lib: expose a provider built from an explicit group list, plus a connect helper with a timeout. Nothing in its C/Python ABI changes.

## Dependencies (each replaces a Go dependency)

| Rust | Replaces | Why |
|---|---|---|
| clap (derive) + clap_complete | cobra | Flags, help, completion |
| serde, serde_json | encoding/json | Derive keeps field order; the default `Map` is sorted like Go maps |
| serde_yaml_ng | sigs.k8s.io/yaml | Policies and adapter manifests |
| yaml-rust2 (marked events) | yaml.v3 nodes | Line numbers in targets-file validation errors |
| jsonschema | santhosh-tekuri/jsonschema | CBOM validation against embedded bom-1.7 |
| kube + k8s-openapi + tokio | client-go | Kubernetes discovery (Services, Ingresses, Gateway API, Istio gateways via DynamicObject) |
| x509-parser, rcgen | crypto/x509 | Certificate algorithm, self-test certificate |
| sha2, hex, regex, chrono | stdlib | IDs, redaction, registry, timestamps |

## Fidelity rules (where Rust differs from Go by default)

1. `json.Marshal` escapes `<`, `>` and `&` as `<`, `>`, `&`, and also U+2028/2029. Apply the same escaping after serialising. The CBOM encoder is the exception: it uses `SetEscapeHTML(false)`.
2. `MarshalIndent` uses two spaces, and the code adds a trailing newline.
3. `time.Time` is RFC3339Nano with trailing zeros trimmed. The zero time is `0001-01-01T00:00:00Z`.
4. A float64 of 0 prints as `0`. A nil slice without `omitempty` prints as `null`, so model those as `Option<Vec<_>>`.
5. `text/tabwriter` with padding 2: each column is padded to its widest cell + 2, and the last cell is not padded.
6. Sort orders: canonical target key, then mode. Findings are sorted as in `report/sort.go`.

## Testing

1. Port the Go golden tests: `testdata/golden/{cbom,model,report}`. The inputs are rebuilt from the Go `_test.go` fixtures.
2. Parity script (`tests/parity.sh`): run `~/go/bin/cagility` and the Rust binary on the same inputs and `diff` the outputs:
   - `assess`, `import`, `swap-simulate` and `plan` on `testdata/`.
   - `verify` against local rustls/openssl test servers.
   - `--help` and `version`.
3. Unit tests in each module, for the parsers and the evaluator.

## Known deviations (accepted)

- Network and TLS error messages come from rustls/std, not Go's `crypto/tls`. The outcome classes still match.
- `version` prints `cagility/v0.5.0 (rustls 0.23)` instead of the Go runtime string. `compat.yaml` gains a `rustls` component that marks X25519MLKEM768 as supported.
- `pr-bot` scans Go source for `CurvePreferences` with a token-level scanner instead of `go/ast`, then pipes the result through the `gofmt` binary (Go's `format.Source`). It reproduces the blank line that Go's printer leaves after a rewritten multi-line literal. Not reproduced: Go mangling a trailing comment on the literal's closing line, comments inside a rewritten literal (dropped), and rejecting unparsable `.go` files during discovery. Without `gofmt` on PATH the rewrite is left unformatted.
- Help text and usage-error wording come from clap, not cobra. For example, an unknown flag prints `error: unexpected argument '--x' found` instead of `error: unknown flag: --x`. Exit code 3 is the same.
- JSON and YAML parse errors use serde's wording, e.g. `expected value at line 1 column 1` instead of `invalid character 'x' looking for beginning of value`.
- The startup runtime-compatibility warning names rustls instead of the Go toolchain.
- `istio` edits YAML in place (block layout, yaml.v3 `SetIndent(2)` style) instead of re-encoding the whole document through yaml.v3. The bytes are the same for yaml.v3-formatted input, which covers all the Go fixtures. On other input, Rust keeps the file's own indentation and blank lines, which Go would normalise.
- `consul` renders Mesh YAML the way sigs.k8s.io/yaml (yaml.v2) does: sorted keys, unindented sequences, the same quoting. Not reproduced: yaml.v2 folding plain strings longer than 80 columns, and YAML 1.1 reading `yes`/`on` as booleans in input files.
- The policy condition `require.profile` is new (phase 6). Go rejects it as an unknown field.
- `plan --adapter cagility-profile` and `--adapter nginx` are new (phase 6), so the unsupported-adapter error lists six adapters.
- The Kubernetes paths (discovery, ConfigMap/Mesh CRD plan, direct apply, rollback) are ported but not run against a cluster.

## Gap-filling phases (after the port)

6. **Link the two policies.** *Done:* `cagility-profile` adapter (`adapter/profile.rs`). It picks the strictest profile offering every desired group and edits `profile = ...` in place. Rollout, pr/direct modes and rollback are shared with the other adapters. *Done:* `nginx` adapter (`adapter/nginx.rs`). `cagility-nginx` is now a lib plus bin, and its `rewrite` is idempotent. The plan fails closed on any `BLOCKS` directive. Installing rustls-libssl stays a manual precheck. *Done:* verify policy rule `require: {profile: <name or path to policy.toml>}`. At load time it expands into `allowedGroups` (the profile's probeable groups), `keyExchange: hybrid` when the profile prefers a hybrid group, and `tlsMinVersion: "1.3"` when the profile drops TLS 1.2. The path form reads the same file the services load, so the two policies cannot drift apart. It cannot be combined with those three conditions. `pq-only` is rejected because the probe cannot negotiate pure ML-KEM. Original text: `plan --adapter cagility-profile` writes the cagility profile TOML for a host or fleet (pr mode: a patch; direct: the file, with a receipt). The verify policy can then say "require the groups of profile X". Also add `nginx` as a 5th adapter on top of `cagility-nginx`.
7. **Sidecar / reverse proxy** (`cagility-proxy`): terminate TLS under the profile and forward plain TCP to the app. It reloads the policy on SIGHUP or file change, so no restart is needed.
8. **Controller + dashboard** (`cagility-control`): a long-running service. It holds the one policy, runs verify on a schedule, drives plan/apply waves, and serves a small web dashboard (fleet posture, findings, plans, rollback) from the same JSON the CLI writes.

Phases 7–8 were approved on 2026-12-16 and are built:

- **7 done:** `cagility-proxy` (std threads, polls the policy, cert and key every 2s and hot-swaps the `ServerConfig`).
- **8 done:** `cagility-control`, a single binary using tiny_http. It runs `cagility verify` on a schedule into `data_dir/runs/`. It serves the posture, findings, runs and plans pages plus `/api/latest`. It drives plan, pr-mode apply and rollback through token-protected POSTs that shell out to the CLI with argument lists.

Known limits (also marked `shortcut:` in the code):
- The proxy's handshake timeout applies per read/write, not to the whole handshake.
- The proxy uses one thread per connection with no cap.
- The controller has no timeout on CLI subprocesses.
- Plan paths are not confined to `data_dir`.
- GET pages are unauthenticated, and the controller binds to localhost by default.

## Order of work

1. Foundations and `version`, `assess`, `swap-simulate` (offline, easy to diff).
2. `verify`: probe, runner, policy, report, CBOM, SARIF, self-test, file discovery, then Kubernetes discovery.
3. `import`.
4. `plan` / `apply` / `rollback` with `openssl-policy`, then `istio`, `consul`, `pr-bot`.
5. Parity script, README, `test.sh`.
