# ADR 0003: Adapter Rollout Planner, Ranking, Fallback Policy, and Automatic Rollback

- **Status**: Accepted
- **Date**: 2026-12-01

## Context

`cagility` v0.3 enforces post-quantum/traditional (PQ/T) hybrid key-exchange policies across heterogeneous TLS configuration surfaces (such as Istio and Consul) through `adapter.Adapter` implementations. Moving live endpoints from classical key exchange (`X25519` / `P-256`) to hybrid key exchange (`X25519MLKEM768`) carries operational risks:

1. Proxy or mesh builds that do not recognize `X25519MLKEM768` may accept configuration silently while continuing to negotiate classical groups.
2. Enlarged PQ ClientHellos or missing classical fallbacks can break legacy clients or middleboxes.
3. Unordered production rollouts risk widespread outages before non-production environments validate the change.

We need a deterministic planner (`internal/planner`) that separates planning from mutation, orders targets by risk and blast radius, and verifies every live mutation with automatic rollback on failure.

## Decision

### 1. Pure Planning vs. Execution Separation

`planner.BuildPlan(ctx, Input) (RolloutPlan, error)` is strictly pure: it performs zero filesystem, git, cluster, or network writes. It pairs failing `model.Finding` entries with their `model.Observation` and matching `adapter.Asset` records, checks compatibility via `compat.Registry`, and delegates per-asset diff generation to `adapter.Plan`.

By default, `BuildPlan` targets `adapter.ModePR` (producing reviewable patches/PRs). `adapter.ModeDirect` is used only when explicitly requested with an approver.

### 2. Wave Ordering

Rollout targets are partitioned into sequential waves:

1. **Wave 1 (non-production)**: Any target whose effective namespace is `dev`, `staging`, `stage`, `test`, `qa`, `sandbox`, or `preview`, or whose `env` label is explicitly set to a non-production value (`env != prod` and `env != production`).
2. **Waves 2+ (production)**: All remaining targets, split into fixed-size batches (`BatchSize`, defaulting to `5`).

By default, `Execute` halts further steps and waves immediately when any step fails precheck, fails `Apply`, or triggers a postcheck rollback, preventing a failed non-production or early-batch rollout from reaching subsequent production waves.

### 3. Data Confidentiality Lifetime and Exposure Ranking

Within each environment tier (before batching production targets into waves), targets are ranked deterministically in descending urgency:

1. **Data lifetime (`cagility.example/data-lifetime`) descending**: Durations such as `10y`, `5y`, `180d`, `30d`, `4w`, `24h`, or bare numeric years (e.g. `10`) are parsed into hours so harvest-now-decrypt-later exposure is prioritized first. Absent labels rank as `0`.
2. **Exposure (`external` before `internal`)**: Externally exposed gateways/ingresses precede internal service-to-service endpoints.
3. **Canonical tie-breaker**: `target.CanonicalKey()`, then adapter name and asset ID.

### 4. Classical Fallback Policy

By default, the planner desires `["X25519MLKEM768", "X25519"]` with `KeepFallback: true` so non-PQ clients continue to connect while PQ-capable clients negotiate hybrid key exchange.

Fallback is disabled (`KeepFallback: false`, desiring hybrid-only groups such as `["X25519MLKEM768"]`) only when the most specific matching `policy.Policy` for the target explicitly forbids classical key exchange:

- A rule's `deniedGroups` includes `X25519` (by name or codepoint `0x001D` / `29`), or
- A rule's `allowedGroups` is non-empty and contains exclusively hybrid groups.

### 5. Prechecks, Postchecks, and Automatic Rollback Guarantees

Before `adapter.Apply` runs on any step, `Execute` enforces:

- **Compatibility precheck**: Every desired group must evaluate to `compat.StatusSupported` in `compat.Registry` for the asset's `Component` and `ComponentVersion`. `StatusUnsupported` always fails closed; `StatusUnknown` fails closed unless `AllowUnknownVersions` is explicitly enabled.
- **Dependency `pq-only` probe (optional)**: Any configured upstream/peer `DependencyTargets` are probed in `pq-only` mode and must return `model.OutcomeNegotiatedHybrid` before `Apply` is permitted.

When postcheck is active (`ModeDirect` or an explicit postcheck hook/flag), `Execute` re-probes the live target immediately after `Apply`:

1. A `pq-offered` probe must return `model.OutcomeNegotiatedHybrid` (recorded with the fixed wording `"server selects hybrid for PQ-capable clients"`).
2. A `classical-only` probe must not introduce a new handshake failure when `KeepFallback` is `true`.

On **any** postcheck error or failed assertion, `Execute` automatically invokes `adapter.Rollback(ctx, receipt)` using the exact `adapter.Receipt` returned by `Apply`, records `RolledBack: true` on the step result, and halts the rollout.

## Consequences

- Planning remains deterministic, testable offline, and side-effect free.
- Unknown or incompatible proxy/runtime versions cannot be silently rolled out.
- Broken direct applies or unintended classical-client regressions are automatically reverted via the adapter's rollback contract and verified against live TLS handshakes.
- All outputs and documentation adhere to the fixed wording `"server selects hybrid for PQ-capable clients"`.
