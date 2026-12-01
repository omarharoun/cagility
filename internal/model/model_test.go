// SPDX-License-Identifier: Apache-2.0

package model_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/model"
)

func TestObservationJSONRoundTripGolden(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	obs := model.Observation{
		ID: "e8d4652062441b62e1e08ef698b6be37",
		Target: model.Target{
			Host:      "payments.internal.example",
			Port:      8443,
			SNI:       "payments.internal.example",
			Namespace: "payments",
			Service:   "payments-api",
			Labels:    map[string]string{"tier": "1"},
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
	}

	gotBytes, err := json.MarshalIndent(obs, "", "  ")
	if err != nil {
		t.Fatalf("marshal observation: %v", err)
	}
	gotBytes = append(gotBytes, '\n')

	goldenPath := filepath.Join("..", "..", "testdata", "golden", "model", "observation.json")
	wantBytes, err := os.ReadFile(goldenPath) //nolint:gosec // test golden file path is static
	if err != nil {
		t.Fatalf("read golden file %s: %v", goldenPath, err)
	}

	if diff := cmp.Diff(string(wantBytes), string(gotBytes)); diff != "" {
		t.Errorf("observation JSON mismatch (-want +got):\n%s", diff)
	}

	var decoded model.Observation
	if err := json.Unmarshal(gotBytes, &decoded); err != nil {
		t.Fatalf("unmarshal observation: %v", err)
	}
	if diff := cmp.Diff(obs, decoded); diff != "" {
		t.Errorf("observation round-trip mismatch (-want +got):\n%s", diff)
	}
}

func TestFindingJSONRoundTripGolden(t *testing.T) {
	t.Parallel()

	finding := model.Finding{
		ID:            "b1f2c3d4e5f60718293a4b5c6d7e8f90",
		ObservationID: "e8d4652062441b62e1e08ef698b6be37",
		PolicyID:      "tier1-hybrid-kex",
		RuleID:        "kex-hybrid-required",
		Status:        model.StatusPass,
		Severity:      "high",
		Reason:        "Server selects hybrid for PQ-capable clients.",
	}

	gotBytes, err := json.MarshalIndent(finding, "", "  ")
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}
	gotBytes = append(gotBytes, '\n')

	goldenPath := filepath.Join("..", "..", "testdata", "golden", "model", "finding.json")
	wantBytes, err := os.ReadFile(goldenPath) //nolint:gosec // test golden file path is static
	if err != nil {
		t.Fatalf("read golden file %s: %v", goldenPath, err)
	}

	if diff := cmp.Diff(string(wantBytes), string(gotBytes)); diff != "" {
		t.Errorf("finding JSON mismatch (-want +got):\n%s", diff)
	}

	var decoded model.Finding
	if err := json.Unmarshal(gotBytes, &decoded); err != nil {
		t.Fatalf("unmarshal finding: %v", err)
	}
	if diff := cmp.Diff(finding, decoded); diff != "" {
		t.Errorf("finding round-trip mismatch (-want +got):\n%s", diff)
	}
}

func TestComputeObservationIDStability(t *testing.T) {
	t.Parallel()

	target := model.Target{
		Host:      "payments.internal.example",
		Port:      8443,
		SNI:       "payments.internal.example",
		Namespace: "payments",
		Service:   "payments-api",
	}

	t1 := time.Date(2026, 12, 1, 10, 1, 12, 0, time.UTC)
	t2 := time.Date(2026, 12, 1, 10, 4, 59, 0, time.UTC)
	t3 := time.Date(2026, 12, 1, 10, 5, 0, 0, time.UTC)

	id1 := model.ComputeObservationID(target, model.ProbeModePQOffered, t1, model.DefaultIDBucket)
	id2 := model.ComputeObservationID(target, model.ProbeModePQOffered, t2, model.DefaultIDBucket)
	id3 := model.ComputeObservationID(target, model.ProbeModePQOffered, t3, model.DefaultIDBucket)
	idMode := model.ComputeObservationID(target, model.ProbeModeClassicalOnly, t1, model.DefaultIDBucket)

	if id1 != id2 {
		t.Errorf("expected same ID within 5m bucket: %q != %q", id1, id2)
	}
	if id1 == id3 {
		t.Errorf("expected different ID across 5m buckets: %q == %q", id1, id3)
	}
	if id1 == idMode {
		t.Errorf("expected different ID for different probe mode: %q == %q", id1, idMode)
	}
}

func TestTargetHelpers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		target      model.Target
		wantAddr    string
		wantSNI     string
		wantDisplay string
	}{
		{
			name: "service with explicit SNI",
			target: model.Target{
				Host:      "10.0.0.5",
				Port:      8443,
				SNI:       "api.payments.svc",
				Namespace: "payments",
				Service:   "api",
			},
			wantAddr:    "10.0.0.5:8443",
			wantSNI:     "api.payments.svc",
			wantDisplay: "api.payments.svc:8443",
		},
		{
			name: "hostname without explicit SNI",
			target: model.Target{
				Host: "edge.example.com",
				Port: 443,
			},
			wantAddr:    "edge.example.com:443",
			wantSNI:     "edge.example.com",
			wantDisplay: "edge.example.com:443",
		},
		{
			name: "IP literal without SNI",
			target: model.Target{
				Host: "127.0.0.1",
				Port: 9443,
			},
			wantAddr:    "127.0.0.1:9443",
			wantSNI:     "",
			wantDisplay: "127.0.0.1:9443",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.target.Address(); got != tc.wantAddr {
				t.Errorf("Address() = %q, want %q", got, tc.wantAddr)
			}
			if got := tc.target.EffectiveSNI(); got != tc.wantSNI {
				t.Errorf("EffectiveSNI() = %q, want %q", got, tc.wantSNI)
			}
			if got := tc.target.DisplayName(); got != tc.wantDisplay {
				t.Errorf("DisplayName() = %q, want %q", got, tc.wantDisplay)
			}
		})
	}
}

func TestComputeFindingID(t *testing.T) {
	t.Parallel()

	id1 := model.ComputeFindingID("obs1", "pol1", "rule1")
	id2 := model.ComputeFindingID("obs1", "pol1", "rule1")
	id3 := model.ComputeFindingID("obs1", "pol1", "rule2")
	if id1 != id2 {
		t.Errorf("expected deterministic finding ID: %q != %q", id1, id2)
	}
	if id1 == id3 {
		t.Errorf("expected distinct finding ID for different rule: %q", id1)
	}
}
