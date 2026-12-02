// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/report"
)

var updateGolden = flag.Bool("update", false, "update golden files")

func TestExitCode(t *testing.T) {
	t.Parallel()

	if report.ExitUsageOrInternal != 3 {
		t.Fatalf("ExitUsageOrInternal = %d, want 3", report.ExitUsageOrInternal)
	}

	tests := []struct {
		name     string
		obs      []model.Observation
		findings []model.Finding
		strict   bool
		want     int
	}{
		{
			name: "all pass",
			findings: []model.Finding{
				{ID: "f1", Status: model.StatusPass},
				{ID: "f2", Status: model.StatusWaived},
			},
			strict: true,
			want:   report.ExitPass,
		},
		{
			name: "fail takes precedence over unknown under strict",
			findings: []model.Finding{
				{ID: "f1", Status: model.StatusUnknown},
				{ID: "f2", Status: model.StatusFail},
			},
			strict: true,
			want:   report.ExitFail,
		},
		{
			name: "unknown finding non-strict returns 0",
			findings: []model.Finding{
				{ID: "f1", Status: model.StatusPass},
				{ID: "f2", Status: model.StatusUnknown},
			},
			strict: false,
			want:   report.ExitPass,
		},
		{
			name: "unknown finding strict returns 2",
			findings: []model.Finding{
				{ID: "f1", Status: model.StatusPass},
				{ID: "f2", Status: model.StatusUnknown},
			},
			strict: true,
			want:   report.ExitUnknownStrict,
		},
		{
			name: "no findings with negotiated observations strict returns 0",
			obs: []model.Observation{
				{ID: "o1", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeNegotiatedHybrid},
				{ID: "o2", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeNegotiatedClassical},
			},
			strict: true,
			want:   report.ExitPass,
		},
		{
			name: "no findings with unreachable non-strict returns 0",
			obs: []model.Observation{
				{ID: "o1", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeUnreachable},
			},
			strict: false,
			want:   report.ExitPass,
		},
		{
			name: "no findings with unknown strict returns 2",
			obs: []model.Observation{
				{ID: "o1", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeUnknown},
			},
			strict: true,
			want:   report.ExitUnknownStrict,
		},
		{
			name: "no findings with handshake-failed strict returns 2",
			obs: []model.Observation{
				{ID: "o1", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeHandshakeFailed},
			},
			strict: true,
			want:   report.ExitUnknownStrict,
		},
		{
			name: "no findings with unreachable strict returns 2",
			obs: []model.Observation{
				{ID: "o1", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeUnreachable},
			},
			strict: true,
			want:   report.ExitUnknownStrict,
		},
		{
			name: "matched pass with unmatched pq-offered unreachable strict returns 2",
			obs: []model.Observation{
				{ID: "o-matched", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeNegotiatedHybrid},
				{ID: "o-unmatched", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeUnreachable},
			},
			findings: []model.Finding{
				{ID: "f1", ObservationID: "o-matched", Status: model.StatusPass},
			},
			strict: true,
			want:   report.ExitUnknownStrict,
		},
		{
			name: "matched pass with unmatched pq-offered unreachable non-strict returns 0",
			obs: []model.Observation{
				{ID: "o-matched", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeNegotiatedHybrid},
				{ID: "o-unmatched", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeUnreachable},
			},
			findings: []model.Finding{
				{ID: "f1", ObservationID: "o-matched", Status: model.StatusPass},
			},
			strict: false,
			want:   report.ExitPass,
		},
		{
			name: "classical-only server diagnostic pq-only failure without policy strict returns 0",
			obs: []model.Observation{
				{ID: "o-pq-offered", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeNegotiatedClassical},
				{ID: "o-pq-only", ProbeMode: model.ProbeModePQOnly, Outcome: model.OutcomeHandshakeFailed},
				{ID: "o-classical", ProbeMode: model.ProbeModeClassicalOnly, Outcome: model.OutcomeNegotiatedClassical},
			},
			strict: true,
			want:   report.ExitPass,
		},
		{
			name: "matched pass with classical-only diagnostic pq-only failure strict returns 0",
			obs: []model.Observation{
				{ID: "o-hybrid", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeNegotiatedHybrid},
				{ID: "o-classical-pq-offered", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeNegotiatedClassical},
				{ID: "o-classical-pq-only", ProbeMode: model.ProbeModePQOnly, Outcome: model.OutcomeHandshakeFailed},
			},
			findings: []model.Finding{
				{ID: "f1", ObservationID: "o-hybrid", Status: model.StatusPass},
			},
			strict: true,
			want:   report.ExitPass,
		},
		{
			name: "fail takes precedence over unmatched pq-offered unreachable under strict",
			obs: []model.Observation{
				{ID: "o-matched", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeNegotiatedClassical},
				{ID: "o-unmatched", ProbeMode: model.ProbeModePQOffered, Outcome: model.OutcomeUnreachable},
			},
			findings: []model.Finding{
				{ID: "f1", ObservationID: "o-matched", Status: model.StatusFail},
			},
			strict: true,
			want:   report.ExitFail,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := report.ExitCode(tc.obs, tc.findings, tc.strict)
			if got != tc.want {
				t.Errorf("ExitCode() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestSortObservationsAndFindings(t *testing.T) {
	t.Parallel()

	obs := []model.Observation{
		{
			ID:        "obs-b-classical",
			Target:    model.Target{Host: "b.example", Port: 443},
			ProbeMode: model.ProbeModeClassicalOnly,
		},
		{
			ID:        "obs-a-8443",
			Target:    model.Target{Host: "a.example", Port: 8443},
			ProbeMode: model.ProbeModePQOffered,
		},
		{
			ID:        "obs-b-pq-offered",
			Target:    model.Target{Host: "b.example", Port: 443},
			ProbeMode: model.ProbeModePQOffered,
		},
		{
			ID:        "obs-a-443",
			Target:    model.Target{Host: "a.example", Port: 443},
			ProbeMode: model.ProbeModePQOffered,
		},
		{
			ID:        "obs-b-pq-only",
			Target:    model.Target{Host: "b.example", Port: 443},
			ProbeMode: model.ProbeModePQOnly,
		},
	}

	report.SortObservations(obs)
	gotIDs := make([]string, len(obs))
	for i, o := range obs {
		gotIDs[i] = o.ID
	}
	wantIDs := []string{
		"obs-a-443",
		"obs-a-8443",
		"obs-b-pq-offered",
		"obs-b-pq-only",
		"obs-b-classical",
	}
	if diff := cmp.Diff(wantIDs, gotIDs); diff != "" {
		t.Errorf("sorted observation IDs mismatch (-want +got):\n%s", diff)
	}

	findings := []model.Finding{
		{ID: "f4", ObservationID: "obs-2", PolicyID: "p1", RuleID: "r1"},
		{ID: "f2", ObservationID: "obs-1", PolicyID: "p2", RuleID: "r1"},
		{ID: "f3", ObservationID: "obs-1", PolicyID: "p1", RuleID: "r2"},
		{ID: "f1", ObservationID: "obs-1", PolicyID: "p1", RuleID: "r1"},
	}

	report.SortFindings(findings)
	gotFIDs := make([]string, len(findings))
	for i, f := range findings {
		gotFIDs[i] = f.ID
	}
	wantFIDs := []string{"f1", "f3", "f2", "f4"}
	if diff := cmp.Diff(wantFIDs, gotFIDs); diff != "" {
		t.Errorf("sorted finding IDs mismatch (-want +got):\n%s", diff)
	}
}

func TestReportGolden(t *testing.T) {
	t.Parallel()

	obs, findings := sampleDataset()

	var jsonlBuf bytes.Buffer
	if err := report.WriteObservationsJSONL(&jsonlBuf, obs); err != nil {
		t.Fatalf("WriteObservationsJSONL: %v", err)
	}
	assertGolden(t, filepath.Join("..", "..", "testdata", "golden", "report", "observations.jsonl"), jsonlBuf.Bytes())
	assertNoForbiddenWording(t, jsonlBuf.String())

	var findingsBuf bytes.Buffer
	if err := report.WriteFindingsJSON(&findingsBuf, findings); err != nil {
		t.Fatalf("WriteFindingsJSON: %v", err)
	}
	assertGolden(t, filepath.Join("..", "..", "testdata", "golden", "report", "findings.json"), findingsBuf.Bytes())
	assertNoForbiddenWording(t, findingsBuf.String())

	var tableBuf bytes.Buffer
	if err := report.WriteSummaryTable(&tableBuf, obs, findings); err != nil {
		t.Fatalf("WriteSummaryTable: %v", err)
	}
	assertGolden(t, filepath.Join("..", "..", "testdata", "golden", "report", "summary.txt"), tableBuf.Bytes())
	assertNoForbiddenWording(t, tableBuf.String())
	if !strings.Contains(tableBuf.String(), report.FixedHybridWording) {
		t.Errorf("summary table missing fixed hybrid wording %q", report.FixedHybridWording)
	}
}

func TestReportRedactedGolden(t *testing.T) {
	t.Parallel()

	obs, findings := sampleDataset()

	redactor, err := report.NewRedactor([]byte("cagility-test-salt-v0.1"))
	if err != nil {
		t.Fatalf("NewRedactor: %v", err)
	}
	redactedObs := redactor.RedactObservations(obs)
	redactedFindings := redactor.RedactFindings(findings, obs)

	var jsonlBuf bytes.Buffer
	if err := report.WriteObservationsJSONL(&jsonlBuf, redactedObs); err != nil {
		t.Fatalf("WriteObservationsJSONL: %v", err)
	}
	assertGolden(t, filepath.Join("..", "..", "testdata", "golden", "report", "observations.redacted.jsonl"), jsonlBuf.Bytes())
	assertNoLeakedHostnames(t, jsonlBuf.String())
	assertNoForbiddenWording(t, jsonlBuf.String())

	var findingsBuf bytes.Buffer
	if err := report.WriteFindingsJSON(&findingsBuf, redactedFindings); err != nil {
		t.Fatalf("WriteFindingsJSON: %v", err)
	}
	assertGolden(t, filepath.Join("..", "..", "testdata", "golden", "report", "findings.redacted.json"), findingsBuf.Bytes())
	assertNoLeakedHostnames(t, findingsBuf.String())
	assertNoForbiddenWording(t, findingsBuf.String())

	var tableBuf bytes.Buffer
	if err := report.WriteSummaryTable(&tableBuf, redactedObs, redactedFindings); err != nil {
		t.Fatalf("WriteSummaryTable: %v", err)
	}
	assertGolden(t, filepath.Join("..", "..", "testdata", "golden", "report", "summary.redacted.txt"), tableBuf.Bytes())
	assertNoLeakedHostnames(t, tableBuf.String())
	assertNoForbiddenWording(t, tableBuf.String())
}

func TestRedactorRandomSaltAndBoundaries(t *testing.T) {
	t.Parallel()

	r1, err := report.NewRedactor(nil)
	if err != nil {
		t.Fatalf("NewRedactor(nil) #1: %v", err)
	}
	r2, err := report.NewRedactor(nil)
	if err != nil {
		t.Fatalf("NewRedactor(nil) #2: %v", err)
	}

	p1 := r1.Pseudonym("api.internal.example")
	p2 := r2.Pseudonym("api.internal.example")
	if !strings.HasPrefix(p1, "redacted-") || len(p1) != len("redacted-")+12 {
		t.Errorf("unexpected pseudonym format: %q", p1)
	}
	if p1 == p2 {
		t.Errorf("expected distinct random salts to produce distinct pseudonyms: %q", p1)
	}
	if got := r1.Pseudonym(""); got != "" {
		t.Errorf("Pseudonym(\"\") = %q, want empty", got)
	}

	// Ensure a short service name like "api" does not corrupt words such as "capabilities".
	obs := []model.Observation{
		{
			ID: "obs-boundary",
			Target: model.Target{
				Host:      "10.0.0.10",
				Port:      443,
				Namespace: "core",
				Service:   "api",
			},
			Outcome: model.OutcomeNegotiatedHybrid,
		},
	}
	findings := []model.Finding{
		{
			ID:            "f-boundary",
			ObservationID: "obs-boundary",
			PolicyID:      "p1",
			RuleID:        "r1",
			Status:        model.StatusPass,
			Reason:        "Server selects hybrid for PQ-capable clients; api.core.svc:443 capabilities unchanged.",
		},
	}

	redactedFindings := r1.RedactFindings(findings, obs)
	gotReason := redactedFindings[0].Reason
	if !strings.Contains(gotReason, "capabilities") {
		t.Errorf("word boundary violated in reason: %q", gotReason)
	}
	if strings.Contains(gotReason, "api.core.svc") {
		t.Errorf("service name not redacted in reason: %q", gotReason)
	}
	if !strings.Contains(gotReason, ".core.svc:443") {
		t.Errorf("namespace/port should remain intact in reason: %q", gotReason)
	}
}

func TestWriteFindingsJSONNilBecomesEmptyArray(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	if err := report.WriteFindingsJSON(&buf, nil); err != nil {
		t.Fatalf("WriteFindingsJSON(nil): %v", err)
	}
	if got := buf.String(); got != "[]\n" {
		t.Errorf("WriteFindingsJSON(nil) = %q, want %q", got, "[]\n")
	}
}

func sampleDataset() ([]model.Observation, []model.Finding) {
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	paymentsTarget := model.Target{
		Host:      "payments.internal.example",
		Port:      8443,
		SNI:       "payments.internal.example",
		Namespace: "payments",
		Service:   "payments-api",
		Labels:    map[string]string{"tier": "1"},
	}
	legacyTarget := model.Target{
		Host:      "legacy.payments.example",
		Port:      8443,
		SNI:       "legacy.payments.example",
		Namespace: "payments",
		Service:   "legacy-billing",
	}
	checkoutTarget := model.Target{
		Host:      "checkout.internal.example",
		Port:      8443,
		SNI:       "checkout.internal.example",
		Namespace: "payments",
		Service:   "checkout-api",
	}
	middleboxTarget := model.Target{
		Host:      "edge.external.example",
		Port:      443,
		SNI:       "edge.external.example",
		Namespace: "edge",
		Service:   "edge-gateway",
	}

	// Deliberately unsorted order to verify deterministic sorting in all writers.
	obs := []model.Observation{
		{
			ID:           "obs-middlebox-pq",
			Target:       middleboxTarget,
			ProbeMode:    model.ProbeModePQOffered,
			Outcome:      model.OutcomeHandshakeFailed,
			Flags:        []string{model.FlagPossibleClientHelloSizeIssue},
			ObservedAt:   ts,
			ProbeVersion: "cagility/v0.1.0-dev (go1.27.4)",
			Error:        "dial edge.external.example:443: EOF during TLS handshake",
		},
		{
			ID:            "obs-legacy-pq",
			Target:        legacyTarget,
			ProbeMode:     model.ProbeModePQOffered,
			TLSVersion:    "1.3",
			CipherSuite:   "TLS_AES_128_GCM_SHA256",
			CertAlgorithm: "RSA-2048 / SHA256-RSA",
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "X25519",
				Codepoint: "0x001D",
			},
			Outcome:      model.OutcomeNegotiatedClassical,
			ObservedAt:   ts,
			ProbeVersion: "cagility/v0.1.0-dev (go1.27.4)",
		},
		{
			ID:            "obs-checkout-pq",
			Target:        checkoutTarget,
			ProbeMode:     model.ProbeModePQOffered,
			TLSVersion:    "1.3",
			CipherSuite:   "TLS_AES_256_GCM_SHA384",
			CertAlgorithm: "ECDSA-P256 / ECDSA-SHA256",
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "X25519",
				Codepoint: "0x001D",
			},
			Outcome:      model.OutcomeNegotiatedClassical,
			ObservedAt:   ts,
			ProbeVersion: "cagility/v0.1.0-dev (go1.27.4)",
		},
		{
			ID:            "obs-middlebox-classical",
			Target:        middleboxTarget,
			ProbeMode:     model.ProbeModeClassicalOnly,
			TLSVersion:    "1.3",
			CipherSuite:   "TLS_AES_256_GCM_SHA384",
			CertAlgorithm: "ECDSA-P256 / ECDSA-SHA256",
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "X25519",
				Codepoint: "0x001D",
			},
			Outcome:      model.OutcomeNegotiatedClassical,
			ObservedAt:   ts,
			ProbeVersion: "cagility/v0.1.0-dev (go1.27.4)",
		},
		{
			ID:            "obs-payments-pq",
			Target:        paymentsTarget,
			ProbeMode:     model.ProbeModePQOffered,
			TLSVersion:    "1.3",
			CipherSuite:   "TLS_AES_256_GCM_SHA384",
			CertAlgorithm: "ECDSA-P256 / ECDSA-SHA256",
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "X25519MLKEM768",
				Codepoint: "0x11EC",
			},
			Outcome:      model.OutcomeNegotiatedHybrid,
			ObservedAt:   ts,
			ProbeVersion: "cagility/v0.1.0-dev (go1.27.4)",
		},
	}

	findings := []model.Finding{
		{
			ID:            "find-payments-pass",
			ObservationID: "obs-payments-pq",
			PolicyID:      "tier1-hybrid-kex",
			RuleID:        "kex-hybrid-required",
			Status:        model.StatusPass,
			Severity:      "high",
			Reason:        "Server selects hybrid for PQ-capable clients (X25519MLKEM768).",
		},
		{
			ID:            "find-checkout-fail",
			ObservationID: "obs-checkout-pq",
			PolicyID:      "tier1-hybrid-kex",
			RuleID:        "kex-hybrid-required",
			Status:        model.StatusFail,
			Severity:      "high",
			Reason:        "checkout.internal.example:8443 negotiated classical X25519 instead of hybrid.",
		},
		{
			ID:            "find-middlebox-unknown",
			ObservationID: "obs-middlebox-pq",
			PolicyID:      "tier1-hybrid-kex",
			RuleID:        "kex-hybrid-required",
			Status:        model.StatusUnknown,
			Severity:      "high",
			Reason:        "Probe to edge-gateway (edge.external.example:443) failed during handshake.",
		},
		{
			ID:            "find-legacy-waived",
			ObservationID: "obs-legacy-pq",
			PolicyID:      "tier1-hybrid-kex",
			RuleID:        "kex-hybrid-required",
			Status:        model.StatusWaived,
			Severity:      "high",
			Reason:        "Waived for legacy.payments.example:8443: Vendor appliance, ticket SEC-1234.",
		},
	}

	return obs, findings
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
			t.Errorf("output contains forbidden wording %q:\n%s", forbidden, s)
		}
	}
}

func assertNoLeakedHostnames(t *testing.T, s string) {
	t.Helper()
	leaks := []string{
		"payments.internal.example",
		"payments-api",
		"legacy.payments.example",
		"legacy-billing",
		"edge.external.example",
		"edge-gateway",
		"checkout.internal.example",
		"checkout-api",
	}
	for _, leak := range leaks {
		if strings.Contains(s, leak) {
			t.Errorf("redacted output leaked %q:\n%s", leak, s)
		}
	}
}
