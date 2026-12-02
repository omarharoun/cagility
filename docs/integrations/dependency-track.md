# OWASP Dependency-Track Integration

`cagility verify` emits a schema-validated **CycloneDX 1.7 CBOM** (`cbom.json`) containing probed TLS endpoints (`services`), observed TLS protocol versions (`cryptographic-asset` with `assetType: protocol`), negotiated key-exchange groups and leaf certificate algorithms (`assetType: algorithm`), dependency edges, and `cagility:` provenance properties.

You can ingest `./out/cbom.json`—or a merged CBOM from `cagility import`—directly into **OWASP Dependency-Track** via its `/api/v1/bom` endpoint.

> **Wording & Topology Note:** Every `negotiated-hybrid` service in `cbom.json` records `cagility:note: "server selects hybrid for PQ-capable clients"`. Because CBOMs reveal internal hostnames and service topology, pass `--redact-hostnames` if the Dependency-Track instance is shared across teams or external environments.

---

## Prerequisites

1. A Dependency-Track API server (e.g., `https://dtrack.internal.example`).
2. An API key belonging to a team with **`BOM_UPLOAD`** (and optionally **`PROJECT_CREATION_UPLOAD`** for auto-creating projects).
3. `cagility` (`v0.5.0+`) installed locally or running in CI.

---

## Option 1: Upload from the CLI (`curl`)

### 1. Generate `cbom.json`

```bash
cagility verify \
  --targets targets.yaml \
  --policy policy.yaml \
  --out ./out
```

Or discover a Kubernetes cluster in read-only mode (optionally redacting hostnames):

```bash
cagility verify --kube --namespaces payments,edge --redact-hostnames --out ./out
```

### 2. Upload via Multipart HTTP `POST` (Recommended)

**To an existing Dependency-Track project (by UUID):**

```bash
curl --fail --silent --show-error -X POST \
  "${DTRACK_URL}/api/v1/bom" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" \
  -F "project=${DTRACK_PROJECT_UUID}" \
  -F "bom=@./out/cbom.json"
```

**Or auto-create the project by name and version:**

```bash
curl --fail --silent --show-error -X POST \
  "${DTRACK_URL}/api/v1/bom" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" \
  -F "autoCreate=true" \
  -F "projectName=prod-edge-tls" \
  -F "projectVersion=$(date -u +%Y-%m-%d)" \
  -F "bom=@./out/cbom.json"
```

A successful upload returns a JSON processing token (`{"token": "..."}`).

---

## Option 2: Automated Upload from GitHub Actions

Pair `omarharoun/cagility@v0.5.0` with `DependencyTrack/gh-upload-sbom` (or `curl`) on a schedule or release workflow:

```yaml
name: Publish Live TLS CBOM to Dependency-Track

on:
  schedule:
    - cron: "0 6 * * *" # Daily at 06:00 UTC
  workflow_dispatch:

jobs:
  cbom-publish:
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@v4

      - name: Probe TLS 1.3 endpoints and generate CBOM
        id: cagility
        uses: omarharoun/cagility@v0.5.0
        continue-on-error: true
        with:
          targets-file: "targets.yaml"
          policy: "policy.yaml"
          redact-hostnames: "false"
          out-dir: "cagility-out"

      - name: Upload CBOM to Dependency-Track
        if: always() && hashFiles('cagility-out/cbom.json') != ''
        uses: DependencyTrack/gh-upload-sbom@v3
        with:
          serverhostname: ${{ secrets.DTRACK_HOSTNAME }}
          apikey: ${{ secrets.DTRACK_API_KEY }}
          projectname: "prod-edge-tls"
          projectversion: ${{ github.ref_name }}
          bomfilename: ${{ steps.cagility.outputs.cbom-file }}
          autocreate: true

      - name: Enforce cagility verification result
        if: steps.cagility.outputs.exit-code != '0'
        run: |
          echo "cagility exited with code ${{ steps.cagility.outputs.exit-code }}"
          exit "${{ steps.cagility.outputs.exit-code }}"
```

### Storing Credentials

Store `DTRACK_API_KEY` and `DTRACK_HOSTNAME` as GitHub Actions secrets. Never print API keys in logs or pass them into `cagility` flags.

---

## Verifying Ingested Cryptographic Assets

After ingestion completes:
1. Open the target project in Dependency-Track and inspect **Components** (filter by type `cryptographic-asset`) and **Services**.
2. Confirm that hybrid key-exchange groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) appear with `algorithmProperties.primitive: combiner`, `nistQuantumSecurityLevel`, and `cagility:components`.
3. Services where handshakes failed, timed out, or did not report a group remain explicitly marked with their observed `cagility:outcome` (`handshake-failed`, `unreachable`, or `unknown`) and are never promoted to hybrid.
