// SPDX-License-Identifier: Apache-2.0

package cbom_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/cbom"
	"github.com/omarharoun/cagility/internal/model"
)

var updateGolden = flag.Bool("update", false, "update golden files")

func TestCBOMSchemaValidationAndGolden(t *testing.T) {
	t.Parallel()

	obs := sampleObservations()
	data1, err := cbom.Emit(obs, cbom.WithToolVersion("v0.1.0-dev"))
	if err != nil {
		t.Fatalf("cbom.Emit: %v", err)
	}

	// Reversed input order must yield byte-identical output.
	reversed := make([]model.Observation, len(obs))
	for i := range obs {
		reversed[i] = obs[len(obs)-1-i]
	}
	data2, err := cbom.Emit(reversed, cbom.WithToolVersion("v0.1.0-dev"))
	if err != nil {
		t.Fatalf("cbom.Emit(reversed): %v", err)
	}
	if diff := cmp.Diff(string(data1), string(data2)); diff != "" {
		t.Fatalf("CBOM output not deterministic across input orderings (-want +got):\n%s", diff)
	}

	schemaDir := filepath.Join("testdata", "schemas")
	if err := cbom.ValidateJSONDir(data1, schemaDir); err != nil {
		t.Fatalf("schema validation failed: %v", err)
	}

	goldenPath := filepath.Join("..", "..", "testdata", "golden", "cbom", "cbom.json")
	assertGolden(t, goldenPath, data1)
	assertNoForbiddenWording(t, string(data1))

	if !strings.Contains(string(data1), "server selects hybrid for PQ-capable clients") {
		t.Errorf("CBOM missing fixed hybrid wording")
	}

	// Verify decoded structure contains expected protocol, hybrid levels, and dependencies.
	var decoded cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(data1), cdx.BOMFileFormatJSON).Decode(&decoded); err != nil {
		t.Fatalf("decode emitted CBOM: %v", err)
	}
	if decoded.SpecVersion != cdx.SpecVersion1_7 {
		t.Errorf("SpecVersion = %v, want 1.7", decoded.SpecVersion)
	}
	if decoded.Services == nil || len(*decoded.Services) != 5 {
		t.Fatalf("expected 5 services, got %v", decoded.Services)
	}
	if decoded.Components == nil || len(*decoded.Components) == 0 {
		t.Fatalf("expected cryptographic components")
	}
	if decoded.Dependencies == nil || len(*decoded.Dependencies) == 0 {
		t.Fatalf("expected dependency graph")
	}
}

func TestCBOMRedactedGolden(t *testing.T) {
	t.Parallel()

	obs := sampleObservations()
	data, err := cbom.Emit(
		obs,
		cbom.WithToolVersion("v0.1.0-dev"),
		cbom.WithRedactHostnames([]byte("cagility-test-salt-v0.1")),
	)
	if err != nil {
		t.Fatalf("cbom.Emit(redacted): %v", err)
	}

	schemaDir := filepath.Join("testdata", "schemas")
	if err := cbom.ValidateJSONDir(data, schemaDir); err != nil {
		t.Fatalf("redacted CBOM schema validation failed: %v", err)
	}

	goldenPath := filepath.Join("..", "..", "testdata", "golden", "cbom", "cbom.redacted.json")
	assertGolden(t, goldenPath, data)
	assertNoForbiddenWording(t, string(data))

	leaks := []string{
		"payments.internal.example",
		"payments-api",
		"vault.internal.example",
		"vault-hsm",
		"legacy.payments.example",
		"legacy-billing",
		"edge.external.example",
		"edge-gateway",
		"down.internal.example",
		"down-svc",
	}
	for _, leak := range leaks {
		if strings.Contains(string(data), leak) {
			t.Errorf("redacted CBOM leaked %q", leak)
		}
	}
	if !strings.Contains(string(data), `"value": "payments"`) {
		t.Errorf("expected namespace property to remain unredacted")
	}
}

func TestEmptyObservationsValidates(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	data, err := cbom.Emit(nil, cbom.WithToolVersion("v0.1.0-dev"), cbom.WithTimestamp(ts))
	if err != nil {
		t.Fatalf("cbom.Emit(nil): %v", err)
	}
	if err := cbom.ValidateJSONDir(data, filepath.Join("testdata", "schemas")); err != nil {
		t.Fatalf("empty CBOM schema validation failed: %v", err)
	}
}

func TestValidateRejectsInvalidPrimitive(t *testing.T) {
	t.Parallel()

	obs := sampleObservations()[:1]
	data, err := cbom.Emit(obs, cbom.WithToolVersion("v0.1.0-dev"))
	if err != nil {
		t.Fatalf("cbom.Emit: %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// Corrupt the primitive enum on the algorithm component to prove offline validator rejects invalid enums.
	comps := raw["components"].([]any)
	mutated := false
	for _, item := range comps {
		comp := item.(map[string]any)
		cp := comp["cryptoProperties"].(map[string]any)
		if cp["assetType"] == "algorithm" {
			ap := cp["algorithmProperties"].(map[string]any)
			ap["primitive"] = "invented-invalid-primitive"
			mutated = true
			break
		}
	}
	if !mutated {
		t.Fatalf("failed to find algorithm component to mutate")
	}
	badJSON, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal mutated JSON: %v", err)
	}
	if err := cbom.ValidateJSONDir(badJSON, filepath.Join("testdata", "schemas")); err == nil {
		t.Fatalf("expected schema validation to fail for invalid primitive enum, got nil")
	}
}

func sampleObservations() []model.Observation {
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	return []model.Observation{
		{
			ID: "obs-payments-pq",
			Target: model.Target{
				Host:      "payments.internal.example",
				Port:      8443,
				SNI:       "payments.internal.example",
				Namespace: "payments",
				Service:   "payments-api",
			},
			ProbeMode:  model.ProbeModePQOffered,
			TLSVersion: "1.3",
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "X25519MLKEM768",
				Codepoint: "0x11EC",
			},
			CipherSuite:   "TLS_AES_256_GCM_SHA384",
			CertAlgorithm: "ECDSA-P256 / ECDSA-SHA256",
			Outcome:       model.OutcomeNegotiatedHybrid,
			ObservedAt:    ts,
			ProbeVersion:  "cagility/v0.1.0-dev (go1.27.4)",
		},
		{
			ID: "obs-vault-pq",
			Target: model.Target{
				Host:      "vault.internal.example",
				Port:      8200,
				SNI:       "vault.internal.example",
				Namespace: "vault",
				Service:   "vault-hsm",
			},
			ProbeMode:  model.ProbeModePQOffered,
			TLSVersion: "1.3",
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "SecP384r1MLKEM1024",
				Codepoint: "0x11ED",
			},
			CipherSuite:   "TLS_AES_256_GCM_SHA384",
			CertAlgorithm: "Ed25519 / PureEd25519",
			Outcome:       model.OutcomeNegotiatedHybrid,
			ObservedAt:    ts,
			ProbeVersion:  "cagility/v0.1.0-dev (go1.27.4)",
		},
		{
			ID: "obs-legacy-pq",
			Target: model.Target{
				Host:      "legacy.payments.example",
				Port:      8443,
				SNI:       "legacy.payments.example",
				Namespace: "payments",
				Service:   "legacy-billing",
			},
			ProbeMode:  model.ProbeModePQOffered,
			TLSVersion: "1.3",
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "X25519",
				Codepoint: "0x001D",
			},
			CipherSuite:   "TLS_AES_128_GCM_SHA256",
			CertAlgorithm: "RSA-2048 / SHA256-RSA",
			Outcome:       model.OutcomeNegotiatedClassical,
			ObservedAt:    ts,
			ProbeVersion:  "cagility/v0.1.0-dev (go1.27.4)",
		},
		{
			ID: "obs-edge-pq",
			Target: model.Target{
				Host:      "edge.external.example",
				Port:      443,
				SNI:       "edge.external.example",
				Namespace: "edge",
				Service:   "edge-gateway",
			},
			ProbeMode:    model.ProbeModePQOffered,
			Outcome:      model.OutcomeHandshakeFailed,
			Flags:        []string{model.FlagPossibleClientHelloSizeIssue},
			ObservedAt:   ts,
			ProbeVersion: "cagility/v0.1.0-dev (go1.27.4)",
			Error:        "dial edge.external.example:443: EOF during TLS handshake",
		},
		{
			ID: "obs-edge-classical",
			Target: model.Target{
				Host:      "edge.external.example",
				Port:      443,
				SNI:       "edge.external.example",
				Namespace: "edge",
				Service:   "edge-gateway",
			},
			ProbeMode:  model.ProbeModeClassicalOnly,
			TLSVersion: "1.3",
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "unknown-0x9999",
				Codepoint: "0x9999",
			},
			CipherSuite:   "TLS_CHACHA20_POLY1305_SHA256",
			CertAlgorithm: "ECDSA-P256 / ECDSA-SHA256",
			Outcome:       model.OutcomeNegotiatedClassical,
			ObservedAt:    ts,
			ProbeVersion:  "cagility/v0.1.0-dev (go1.27.4)",
		},
		{
			ID: "obs-down-pq",
			Target: model.Target{
				Host:      "down.internal.example",
				Port:      9443,
				SNI:       "down.internal.example",
				Namespace: "ops",
				Service:   "down-svc",
			},
			ProbeMode:    model.ProbeModePQOffered,
			Outcome:      model.OutcomeUnreachable,
			ObservedAt:   ts,
			ProbeVersion: "cagility/v0.1.0-dev (go1.27.4)",
			Error:        "dial tcp down.internal.example:9443: connect: connection refused",
		},
	}
}

func assertGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir golden dir: %v", err)
		}
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatalf("write golden %s: %v", path, err)
		}
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // static testdata golden file path
	if err != nil {
		t.Fatalf("read golden %s: %v", path, err)
	}
	if diff := cmp.Diff(string(want), string(got)); diff != "" {
		t.Errorf("golden mismatch for %s (-want +got):\n%s", path, diff)
	}
}

func assertNoForbiddenWording(t *testing.T, s string) {
	t.Helper()
	lower := strings.ToLower(s)
	for _, forbidden := range []string{"quantum-safe", "secure", "protected"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("output contains forbidden wording %q", forbidden)
		}
	}
}
