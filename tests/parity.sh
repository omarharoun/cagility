#!/bin/bash
# Byte-for-byte parity of the Rust `cagility` against the Go v0.5.0 binary.
# Needs: the Go binary (CAGILITY_GO, default ~/go/bin/cagility), its module source for testdata
# (CAGILITY_GO_SRC), openssl 3.5+ for the verify/swap-simulate servers, git and gofmt for pr-bot.
# Volatile fields (timestamps, observation/finding IDs, commit SHAs, probeVersion) are masked.
set -u
cd "$(dirname "$0")/.."
ROOT=$PWD
GO=${CAGILITY_GO:-$HOME/go/bin/cagility}
SRC=${CAGILITY_GO_SRC:-$HOME/go/pkg/mod/github.com/omarharoun/cagility@v0.5.0}
RS=$ROOT/target/debug/cagility
TD=$SRC/testdata
[ -x "$GO" ] || { echo "skip: Go cagility not found at $GO"; exit 0; }
[ -d "$TD" ] || { echo "skip: Go testdata not found at $TD"; exit 0; }
cargo build -q -p cagility-cli || exit 1

W=$(mktemp -d)
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$W"' EXIT
total=0; bad=0

mask() {
  sed -E 's/"(createdAt|startedAt|completedAt|appliedAt|observedAt|generatedAt|timestamp)": ?"[^"]*"/"\1": "T"/g;
    s/(obs|fnd)-[0-9a-f]{16}/ID/g; s/"rcpt-[0-9a-f]{16}"/"RCPT"/g;
    s/redacted-[0-9a-f]{12}/REDACTED/g; s/"(bom-ref|ref)": "service:[0-9a-f]{16}"/"\1": "service:H"/g; s/"service:[0-9a-f]{16}"/"service:H"/g; s/"(id|observationId|findingId)": ?"[0-9a-f]{32}"/"\1": "ID"/g;
    s/"(git:commit|commit|git:baseCommit)": "[0-9a-f]{40}"/"\1": "SHA"/g;
    s/cagility\/v0\.5\.0 \([^)]*\)/cagility\/v0.5.0 (RUNTIME)/g;
    s/openssl-policy, pr-bot, cagility-profile, or nginx\)/openssl-policy, or pr-bot)/;
    s/urn:uuid:[0-9a-f-]{36}/urn:uuid:U/g; s#'"$W"'/(go|rs)#W#g' "$1"
}

# same(label, file...) compares files written by both runs
same() {
  local label=$1 f; shift
  for f in "$@"; do
    total=$((total + 1))
    if ! diff <(mask "$W/go/$f") <(mask "$W/rs/$f") > /dev/null 2>&1; then
      bad=$((bad + 1)); echo "DIFF [$label] $f"; diff <(mask "$W/go/$f") <(mask "$W/rs/$f") | head -10
    fi
  done
}

# both(label, cmd...) runs one command with each binary in $W/{go,rs}, capturing output and exit code
n=0
both() {
  local label=$1; shift; n=$((n + 1))
  for impl in go rs; do
    local b=$GO; [ $impl = rs ] && b=$RS
    (cd "$W/$impl" && "$b" "$@" > "out$n.txt" 2>&1; echo "rc=$?" >> "out$n.txt")
  done
  same "$label" "out$n.txt"
}

setup() { rm -rf "$W/go" "$W/rs"; mkdir -p "$W/go" "$W/rs"; for i in go rs; do (cd "$W/$i" && "$@"); done; }

# ---------- assess ----------
setup true
for f in $(grep -rl bomFormat "$TD" --include='*.json'); do
  for fmt in table json markdown sarif; do
    for fo in none deprecated quantum-vulnerable; do both assess assess "$f" --format $fmt --fail-on $fo --strict; done
  done
done
both assess assess /nonexistent.json

# ---------- import ----------
K1=$TD/cbomkit/cbomkit-go-1.6.json; K2=$TD/cbomkit/cbomkit-gateway-1.7.json; L1=$TD/golden/cbom/cbom.json
both import import --cbomkit "$K1"
both import import --cbomkit "$K1" --cbomkit "$K2"
both import import --cbomkit "$K1,$K2"
for L in "$L1" "$TD/golden/cbom/cbom.redacted.json" "$TD/adapters/prbot/cbom.json"; do
  both import import --live "$L" --cbomkit "$K1"
  both import import --live "$L" --cbomkit "$K2" --cbomkit "$K1"
done
both import import --cbomkit /nonexistent

# ---------- verify + swap-simulate against local TLS servers ----------
if openssl list -kem-algorithms 2>/dev/null | grep -qi mlkem; then
  base=$((20000 + RANDOM % 20000))
  CERT=$ROOT/tests/certs/server.pem; KEY=$ROOT/tests/certs/server.key
  start() { openssl s_server -quiet -accept "127.0.0.1:$1" -cert "$CERT" -key "$KEY" "${@:2}" > /dev/null 2>&1 & PIDS+=($!); }
  start $base -tls1_3 -groups X25519MLKEM768:X25519
  start $((base + 1)) -tls1_3 -groups X25519:P-256
  start $((base + 2)) -no_tls1_3
  sleep 1
  setup sh -c "printf -- '- host: 127.0.0.1\n  port: $base\n  sni: localhost\n- host: 127.0.0.1\n  port: $((base + 1))\n  sni: localhost\n- host: 127.0.0.1\n  port: $((base + 2))\n  sni: localhost\n- host: 127.0.0.1\n  port: $((base + 3))\n' > targets.yaml"
  both verify verify --targets targets.yaml
  both verify verify --targets targets.yaml --format json
  both verify verify --targets targets.yaml --policy "$TD/policy.yaml" --format markdown
  both verify verify --targets targets.yaml --redact-hostnames
  both verify verify --targets targets.yaml --out out
  same verify out/observations.jsonl out/findings.json out/findings.sarif out/summary.md out/cbom.json
  for g in X25519 X25519MLKEM768 P-256 4588 CurveP256 bogus 99; do
    both swap swap-simulate --targets targets.yaml --retire $g --out sw-$g
    [ -f "$W/go/sw-$g/swap-simulation.json" ] && same swap "sw-$g/swap-simulation.json"
  done
else
  echo "skip: verify/swap-simulate (openssl without ML-KEM)"
fi

# ---------- plan / apply / rollback: openssl-policy ----------
setup sh -c "mkdir cfg && cp '$TD'/adapters/openssl/* cfg/ && chmod -R u+w cfg"
both openssl plan --adapter openssl-policy --host-config cfg/openssl.cnf --out plan.json
both openssl plan --adapter openssl-policy --host-config cfg
both openssl plan --adapter nope
both openssl plan --adapter openssl-policy --batch-size 0
both openssl apply --plan plan.json --out-dir art --out report.json
both openssl apply --plan plan.json --mode direct --allow-direct --approve x
both openssl rollback --receipt report.json
same openssl plan.json report.json

# ---------- pr-bot (git and non-git repos) ----------
if command -v gofmt > /dev/null && command -v git > /dev/null; then
  mkrepo() {
    mkdir -p "$1/server" "$1/client" "$1/other"; printf 'module example.com/svc\n\ngo 1.24\n' > "$1/go.mod"
    printf 'package server\n\nimport (\n\t"crypto/tls"\n)\n\nfunc NewTLSConfig() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion: tls.VersionTLS12,\n\t\t// prefer modern curves\n\t\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n\t}\n}\n' > "$1/server/tls.go"
    printf 'package client\n\nimport (\n\tctls "crypto/tls"\n\t"fmt"\n)\n\nfunc cfg() *ctls.Config {\n\tc := &ctls.Config{}\n\tc.CurvePreferences = []ctls.CurveID{\n\t\tctls.CurveP384,\n\t\tctls.CurveP256,\n\t}\n\tfmt.Println(c)\n\treturn c\n}\n' > "$1/client/c.go"
    printf 'package other\n\nimport . "crypto/tls"\n\nvar X = Config{CurvePreferences: []CurveID{X25519MLKEM768, X25519}}\nvar Y = Config{CurvePreferences: []CurveID{CurveP521}}\n' > "$1/other/d.go"
    cp "$TD/adapters/prbot/cbom.json" "$1/"
  }
  setup sh -c "true"
  for i in go rs; do
    (cd "$W/$i" && mkrepo repo && mkrepo nogit && cd repo && git init -q -b main && git add -A && git -c user.name=t -c user.email=t@t commit -qm init)
  done
  both prbot plan --adapter pr-bot --repo repo --out plan.json
  both prbot plan --adapter pr-bot --repo repo --cbom repo/cbom.json --out plan-cbom.json
  both prbot plan --adapter pr-bot --cbom nogit/cbom.json --out plan-ng.json
  both prbot apply --plan plan.json --out-dir art --out report.json
  both prbot rollback --receipt report.json
  both prbot apply --plan plan-ng.json --out-dir art-ng --out report-ng.json
  both prbot apply --plan plan-ng.json --mode direct --allow-direct --approve me --out report-d.json
  both prbot rollback --receipt report-d.json
  same prbot plan.json plan-cbom.json plan-ng.json report.json report-ng.json nogit/server/tls.go
else
  echo "skip: pr-bot (needs gofmt and git)"
fi

# ---------- istio / consul ----------
setup sh -c "mkdir istio consul && cp '$TD'/adapters/istio/* istio/ && cp '$TD'/adapters/consul/* consul/ && chmod -R u+w istio consul"
both mesh plan --adapter istio --manifest-dir istio --out p1.json
both mesh plan --adapter consul --manifest-dir consul --allow-unknown-versions --out p2.json
both mesh plan --adapter consul --manifest-dir consul
both mesh apply --plan p1.json --out-dir a1 --out r1.json
both mesh apply --plan p2.json --out-dir a2 --out r2.json
both mesh apply --plan p1.json --mode direct --allow-direct --approve me --postcheck=false --out r3.json
same mesh p1.json p2.json r1.json r2.json r3.json istio/istio-configmap.yaml istio/istio-operator.yaml
both mesh rollback --receipt r3.json
same mesh istio/istio-configmap.yaml istio/istio-operator.yaml

echo "parity: $total comparisons, $bad differ"
[ $bad -eq 0 ]
