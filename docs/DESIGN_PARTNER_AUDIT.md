# 30-Minute Read-Only Cluster Audit Playbook

This playbook guides platform and security teams through a fast, strictly **read-only** TLS 1.3 post-quantum key-exchange audit on a real Kubernetes cluster using `cagility verify`. It is designed to answer one concrete question in under 30 minutes:

> **Which TLS endpoints in our cluster actually negotiate hybrid key exchange on the wire ("server selects hybrid for PQ-capable clients"), which silently fall back to classical, and which drop enlarged PQ ClientHellos?**

This playbook also aligns with the `docs/SPEC.md` validation gate: comparing what a team believes is enabled in configuration against observed handshake evidence.

---

## Safety & Zero-Write Guarantees

Before requesting cluster access, share these verifiable properties with your platform or security reviewer:

1. **Zero cluster writes**: `cagility verify --kube` performs `get` and `list` calls only against Services, Ingresses, Gateway API `Gateways`, and Istio `Gateways`. It creates no pods, CRDs, or patches.
2. **Zero application data**: Each probe performs a TLS 1.3 handshake only, inspects `tls.ConnectionState.CurveID`, and closes immediately with a clean `close_notify` alert.
3. **Bounded impact**: Default concurrency is `10`, per-probe timeout is `5s`, and an in-process cache limits probes to one per target/mode per 5 minutes. Scope further with `--namespaces`.
4. **No secrets, optional redaction**: No private keys, tokens, or payload bytes are read or emitted. Passing `--redact-hostnames` replaces all hostnames, SNI values, and service names with salted SHA-256 pseudonyms across `stdout`, `observations.jsonl`, `findings.json`, `cbom.json`, `findings.sarif`, and `summary.md`.
5. **Fail-closed startup self-test**: Before probing any target, `cagility` runs an in-process hybrid TLS self-test to prove the local binary's Go TLS stack negotiates `X25519MLKEM768` (`0x11EC`) and reports non-zero `CurveID`.

---

## Minutes 0–5: Pre-Flight Checklist

- [ ] **Install `cagility` (`v0.5.0+`)** on a workstation or jump host with network reachability to target ingress/gateway/service endpoints:
  ```bash
  # Signed release archive from https://github.com/omarharoun/cagility/releases/tag/v0.5.0
  # or: docker run --rm ghcr.io/omarharoun/cagility:v0.5.0 version
  # or: go install github.com/omarharoun/cagility/cmd/cagility@v0.5.0
  cagility version
  ```
- [ ] **Verify minimal read-only RBAC** (no `namespaces`, `secrets`, `pods`, or write verbs required):
  ```yaml
  apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata:
    name: cagility-verifier-readonly
  rules:
    - apiGroups: [""]
      resources: ["services"]
      verbs: ["get", "list"]
    - apiGroups: ["networking.k8s.io"]
      resources: ["ingresses"]
      verbs: ["get", "list"]
    - apiGroups: ["gateway.networking.k8s.io"]
      resources: ["gateways"]
      verbs: ["get", "list"]
    - apiGroups: ["networking.istio.io"]
      resources: ["gateways"]
      verbs: ["get", "list"]
  ```
  You can verify your current principal has zero write permissions before running:
  ```bash
  kubectl auth can-i list services --all-namespaces
  kubectl auth can-i list ingresses.networking.k8s.io --all-namespaces
  kubectl auth can-i patch services --all-namespaces # expected: no (when using readonly SA)
  ```
- [ ] **Record pre-audit expectations**: Write down which namespaces or gateways your team *believes* already negotiate `X25519MLKEM768` (or another hybrid group).
- [ ] **Select target namespaces** (start with 1–3 high-priority namespaces such as `edge`, `ingress`, or `payments`).

---

## Minutes 5–15: Run the Read-Only Verification

### Option A: Redacted Audit Export (Safe to Share Anonymized Findings)

```bash
cagility verify \
  --kube \
  --namespaces edge,payments \
  --redact-hostnames \
  --out ./audit-redacted
```

### Option B: Internal Audit with Policy Evaluation

Create a lightweight read-only audit policy (`audit-policy.yaml`):

```yaml
apiVersion: cagility.io/v1alpha1
kind: Policy
metadata:
  name: audit-hybrid-kex
spec:
  selector:
    namespaces: [edge, payments]
  rules:
    - id: kex-hybrid-required
      require:
        keyExchange: hybrid
      severity: high
    - id: tls-min-version
      require:
        tlsMinVersion: "1.3"
      severity: medium
```

Run against the cluster (use `--kube-context <ctx>` if targeting a non-default kubeconfig context):

```bash
cagility verify \
  --kube \
  --namespaces edge,payments \
  --policy ./audit-policy.yaml \
  --out ./audit-internal
```

*(Note: If running from outside the cluster, internal `*.svc` endpoints will report `unreachable` while external Ingress/Gateway endpoints are probed. To audit cluster-internal Services without modifying the cluster, run the `charts/cagility` read-only Helm CronJob or an ephemeral read-only `kubectl run` pod using `ghcr.io/omarharoun/cagility:v0.5.0`.)*

---

## Minutes 15–25: Inspect the Evidence

Review `./audit-internal/summary.md` (or `./audit-redacted/summary.md`) and `./audit-internal/observations.jsonl`:

1. **`negotiated-hybrid`**: Server selects hybrid for PQ-capable clients (check `negotiatedGroup.name`, e.g., `X25519MLKEM768` `0x11EC`).
2. **`negotiated-classical`**: Server completed TLS 1.3 with a classical group (e.g., `X25519` `0x001D` or `P-256` `0x0017`). Compare against your pre-audit expectations—this highlights config-vs-wire drift.
3. **`handshake-failed` + `possible-clienthello-size-issue`**: `pq-offered` failed while `classical-only` succeeded on the same target. This flags a middlebox, firewall, or proxy dropping enlarged PQ ClientHello records before you roll out hybrid globally.
4. **`handshake-failed` + `tls13-not-supported`**: Endpoint does not speak TLS 1.3 (required for IETF hybrid PQ/T key exchange).
5. **`unreachable` / `unknown`**: Kept explicitly unknown—never counted as passing.

Optional read-only retirement check (`swap-simulate`, Beta) to see which endpoints would break if `X25519` were retired:

```bash
cagility swap-simulate \
  --retire X25519 \
  --kube-context "$(kubectl config current-context)" \
  --namespaces edge,payments \
  --redact-hostnames \
  --out ./audit-redacted
```

---

## Minutes 25–30: Capture Anonymized Audit Findings

Fill out this template (using counts from `--redact-hostnames` output) to compare expectations against observed wire reality and inform prioritization:

```markdown
### Anonymized Cluster Audit Summary

- **Date (UTC)**: YYYY-MM-DD
- **cagility version / Go version**: (`cagility version`)
- **Cluster stack**: (e.g., EKS / GKE / AKS / OpenShift; Ingress / Envoy Gateway / Istio version)
- **Audit mode**: External kubeconfig / In-cluster CronJob
- **Namespaces audited**: N namespaces (redacted)
- **Wall-clock runtime**: MM:SS

#### Observed `pq-offered` Outcomes
| Outcome | Count | Notes |
| --- | --- | --- |
| `negotiated-hybrid` (server selects hybrid for PQ-capable clients) | 0 | Groups seen: e.g. `X25519MLKEM768` |
| `negotiated-classical` | 0 | Groups seen: e.g. `X25519`, `P-256` |
| `handshake-failed` (`possible-clienthello-size-issue`) | 0 | |
| `handshake-failed` (`tls13-not-supported`) | 0 | |
| `handshake-failed` (other) | 0 | |
| `unreachable` | 0 | (e.g., cluster-internal `.svc` from external host) |
| `unknown` | 0 | |

#### Config-vs-Wire Surprises (Validation Gate)
1. Did any endpoint believed to have hybrid enabled actually report `negotiated-classical`? (Yes / No + root cause if known)
2. Did any endpoint trigger `possible-clienthello-size-issue`? (Yes / No)
3. Was the emitted `cbom.json` usable in your existing inventory / Dependency-Track pipeline? (Yes / No + feedback)
4. What was the biggest friction point during the 30-minute run?
```
