# PQCA CBOMkit + `cagility` Companion Workflow

Static scanners and active TLS verifiers answer different halves of the post-quantum migration question:

| Layer | Tool | What it proves |
| --- | --- | --- |
| **Static (code, configs, images)** | PQCA **`cbomkit-theia`** (and `cbomkit`) | Which certificates, keys, OpenSSL configs, and library references exist on disk or inside a container image. |
| **Live wire (TLS 1.3 handshake)** | **`cagility verify`** | Which key-exchange group the running endpoint actually negotiates on the wire (**"server selects hybrid for PQ-capable clients"** vs. classical fallback or oversized-ClientHello failure). |
| **Unified inventory** | **`cagility import`** | Merges static CBOMkit CycloneDX 1.6/1.7 documents and live `cagility` CBOM output into one deduplicated, schema-validated **CycloneDX 1.7 CBOM** with `cagility:source` provenance tags and preserved `evidence.occurrences`. |

---

## End-to-End Workflow

### Step 1: Run Static Discovery with PQCA `cbomkit-theia`

Scan a source repository and/or built container image with `cbomkit-theia` to capture static cryptographic assets:

```bash
mkdir -p ./out

# Scan a local application repository
cbomkit-theia dir ./my-service > ./out/cbomkit-repo.json

# Optional: scan a built container image
cbomkit-theia image ghcr.io/my-org/my-service:latest > ./out/cbomkit-image.json
```

### Step 2: Run Active Wire Verification with `cagility verify`

Probe the live staging or production endpoints for the same service (read-only TLS 1.3 handshakes, zero application data):

```bash
cagility verify \
  api.example.com edge.example.com:8443 \
  --policy policy.yaml \
  --out ./out
```

Or discover endpoints directly from Kubernetes:

```bash
cagility verify --kube --namespaces payments,edge --policy policy.yaml --out ./out
```

This writes `./out/cbom.json` alongside `observations.jsonl`, `findings.json`, `findings.sarif`, and `summary.md`.

### Step 3: Merge Static + Live Inventories (`cagility import`)

Combine one or more CBOMkit 1.6/1.7 JSON files with the live `./out/cbom.json` into a single deduplicated CycloneDX 1.7 CBOM:

```bash
cagility import \
  --live ./out/cbom.json \
  --cbomkit ./out/cbomkit-repo.json \
  --cbomkit ./out/cbomkit-image.json \
  --out ./out/merged-cbom.json
```

What `cagility import` guarantees:
- **Deterministic deduplication**: Identical services, TLS protocols, and cryptographic algorithms are merged without duplicate `bom-ref` entries.
- **Provenance tracking**: Components and services carry `cagility:source` properties distinguishing static CBOMkit findings from live `cagility` handshake observations.
- **Preserved code locations**: Static `evidence.occurrences` (file paths and line numbers) remain intact and dependency edges are rewritten cleanly.
- **Offline CycloneDX 1.7 schema validation**: `cagility import` validates the merged document against the embedded CycloneDX 1.7 JSON schema before writing `./out/merged-cbom.json` and fails closed on schema errors.

---

## Step 4 (Optional): Trace Wire Drift Back to Go Code (`pr-bot`, Experimental)

When `cagility verify` reports `negotiated-classical` on a Go service whose static CBOM contains `evidence.occurrences`, you can inspect and plan a local remediation patch using the experimental `pr-bot` adapter:

```bash
# Pure planning (zero writes)
cagility plan \
  --adapter pr-bot \
  --repo ./my-service \
  --cbom ./out/merged-cbom.json \
  --out ./out/prbot-plan.json

# Local PR-mode artifacts and local git branch only (never pushes to remote)
cagility apply \
  --plan ./out/prbot-plan.json \
  --mode pr \
  --out-dir ./out/prbot-artifacts \
  --out ./out/prbot-receipt.json
```

Review the generated `.patch` and `pr-bundle.json` in `./out/prbot-artifacts`, run your repository tests, and re-verify with `cagility verify` after deployment to confirm the server selects hybrid for PQ-capable clients.

---

## Next Steps

- Upload `./out/merged-cbom.json` to OWASP Dependency-Track using [dependency-track.md](dependency-track.md).
- Automate live checks on every deploy with [github-action.md](github-action.md).
