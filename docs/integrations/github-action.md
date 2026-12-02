# GitHub Actions + SARIF Code Scanning Integration

`omarharoun/cagility@v0.5.0` is a composite GitHub Action that downloads the checksum-verified `cagility` release archive, probes configured TLS 1.3 endpoints, appends a deterministic Markdown summary to `$GITHUB_STEP_SUMMARY`, and exposes `cbom.json`, `findings.json`, `findings.sarif`, and `summary.md` as step outputs.

> **Wording Policy:** All Job Summaries, SARIF messages, and CBOM notes report **"server selects hybrid for PQ-capable clients"** and fail closed on unknown, unreachable, or failed handshakes.

---

## Copy-Paste Workflow (PR Gate + Scheduled Drift Monitor)

Save as `.github/workflows/cagility-verify.yml`:

```yaml
name: TLS Hybrid Key-Exchange Verification

on:
  pull_request:
    paths:
      - "targets.yaml"
      - "policy.yaml"
      - "infra/**"
  schedule:
    - cron: "0 7 * * 1" # Weekly on Monday at 07:00 UTC
  workflow_dispatch:

permissions:
  contents: read
  security-events: write # Required to upload SARIF to GitHub Code Scanning

jobs:
  verify-tls:
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@v4

      - name: Run cagility verify
        id: cagility
        uses: omarharoun/cagility@v0.5.0
        continue-on-error: true
        with:
          version: "v0.5.0"
          # Supply either `targets` (comma/space-separated host[:port]) OR `targets-file`:
          targets-file: "targets.yaml"
          policy: "policy.yaml"
          strict: "true"
          redact-hostnames: "false"
          out-dir: "cagility-out"
          write-summary: "true"

      - name: Upload SARIF alerts to GitHub Code Scanning
        if: always() && hashFiles('cagility-out/findings.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.cagility.outputs.sarif-file }}
          category: "cagility-tls-verify"

      - name: Archive CBOM and verification reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: cagility-reports
          path: |
            ${{ steps.cagility.outputs.cbom-file }}
            ${{ steps.cagility.outputs.findings-file }}
            ${{ steps.cagility.outputs.sarif-file }}
            ${{ steps.cagility.outputs.summary-file }}
            cagility-out/observations.jsonl
          retention-days: 30

      - name: Fail job on policy violation or strict unknown
        if: steps.cagility.outputs.exit-code != '0'
        run: |
          echo "cagility exited with code ${{ steps.cagility.outputs.exit-code }}"
          exit "${{ steps.cagility.outputs.exit-code }}"
```

---

## Quick Inline Targets Example (No Inventory File)

For preview environments or a small list of external endpoints, pass `targets` directly without maintaining a `targets.yaml` file:

```yaml
- name: Verify preview endpoints
  id: cagility
  uses: omarharoun/cagility@v0.5.0
  with:
    targets: "api.example.com edge.example.com:8443"
    policy: "policy.yaml"
    out-dir: "cagility-out"
```

---

## Action Inputs & Outputs Reference

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `version` | `v0.5.0` | Release tag of `cagility` to download and verify against `checksums.txt`. |
| `targets` | `""` | Comma- or space-separated list of `host[:port]` endpoints (default port `443`). |
| `targets-file` | `""` | Path to a YAML target inventory file. |
| `policy` | `""` | Optional path to a YAML policy file (`apiVersion: cagility.io/v1alpha1`). |
| `strict` | `"false"` | Exit `2` when any finding or unmatched `pq-offered` observation is `unknown` / failed / unreachable. |
| `redact-hostnames` | `"false"` | Replace hostnames, SNI, and service names with salted SHA-256 pseudonyms across all outputs. |
| `out-dir` | `"cagility-out"` | Directory where all artifacts are written. |
| `write-summary` | `"true"` | Append `summary.md` to `$GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `cbom-file` | Path to generated CycloneDX 1.7 `cbom.json`. |
| `findings-file` | Path to generated `findings.json`. |
| `sarif-file` | Path to generated SARIF 2.1.0 `findings.sarif`. |
| `summary-file` | Path to generated Markdown `summary.md`. |
| `exit-code` | Raw exit code from `cagility verify` (`0` pass, `1` fail, `2` strict unknown, `3` usage/self-test/internal error). |

---

## SARIF Alert Mapping

| Condition | SARIF `ruleId` | SARIF `level` |
| --- | --- | --- |
| Policy finding status `fail` | `cagility/policy-violation` | `error` |
| Policy `unknown` or unmatched `pq-offered` `unknown`/`handshake-failed`/`unreachable` | `cagility/verification-unknown` | `warning` |
| Diagnostic flag `possible-clienthello-size-issue` (`pq-offered` fails, `classical-only` succeeds) | `cagility/clienthello-size-issue` | `warning` |
| Diagnostic flag `tls13-not-supported` | `cagility/tls13-not-supported` | `warning` |
| Passing `negotiated-hybrid` endpoint | *(no alert emitted)* | — |

---

## Sample Policy (`policy.yaml`)

```yaml
apiVersion: cagility.io/v1alpha1
kind: Policy
metadata:
  name: edge-hybrid-kex
spec:
  selector:
    namespaces: []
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
