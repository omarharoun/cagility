// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/report"
)

type parsedSARIFLog struct {
	Schema  string           `json:"$schema"`
	Version string           `json:"version"`
	Runs    []parsedSARIFRun `json:"runs"`
}

type parsedSARIFRun struct {
	Tool struct {
		Driver struct {
			Name           string `json:"name"`
			Version        string `json:"version"`
			InformationURI string `json:"informationUri"`
			Rules          []struct {
				ID                   string                 `json:"id"`
				Name                 string                 `json:"name"`
				ShortDescription     struct{ Text string }  `json:"shortDescription"`
				FullDescription      struct{ Text string }  `json:"fullDescription"`
				Help                 struct{ Text string }  `json:"help"`
				DefaultConfiguration struct{ Level string } `json:"defaultConfiguration"`
			} `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Results    []parsedSARIFResult `json:"results"`
	Properties struct {
		Note    string         `json:"note"`
		Summary map[string]int `json:"summary"`
	} `json:"properties"`
}

type parsedSARIFResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
		LogicalLocations []struct {
			Name               string `json:"name"`
			FullyQualifiedName string `json:"fullyQualifiedName"`
			Kind               string `json:"kind"`
		} `json:"logicalLocations"`
	} `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

func TestWriteSARIFMappingAndSchemaBasics(t *testing.T) {
	t.Parallel()

	obs, findings := sampleDataset()

	var buf bytes.Buffer
	err := report.WriteSARIF(&buf, obs, findings, report.SARIFOptions{
		ToolVersion: "0.5.0",
		ArtifactURI: "policy.yaml",
	})
	if err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}

	raw := buf.String()
	assertNoForbiddenWording(t, raw)

	var log parsedSARIFLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("unmarshal SARIF JSON: %v\n%s", err, raw)
	}

	if log.Schema != report.SARIFSchemaURI {
		t.Errorf("$schema = %q, want %q", log.Schema, report.SARIFSchemaURI)
	}
	if log.Version != "2.1.0" {
		t.Errorf("version = %q, want %q", log.Version, "2.1.0")
	}
	if len(log.Runs) != 1 {
		t.Fatalf("len(runs) = %d, want 1", len(log.Runs))
	}

	run := log.Runs[0]
	if run.Tool.Driver.Name != "cagility" {
		t.Errorf("tool.driver.name = %q, want %q", run.Tool.Driver.Name, "cagility")
	}
	if run.Tool.Driver.Version != "0.5.0" {
		t.Errorf("tool.driver.version = %q, want %q", run.Tool.Driver.Version, "0.5.0")
	}
	if run.Tool.Driver.InformationURI != "https://github.com/omarharoun/cagility" {
		t.Errorf("tool.driver.informationUri = %q, want %q", run.Tool.Driver.InformationURI, "https://github.com/omarharoun/cagility")
	}
	if len(run.Tool.Driver.Rules) != 4 {
		t.Fatalf("len(rules) = %d, want 4", len(run.Tool.Driver.Rules))
	}

	if run.Properties.Note != report.FixedHybridWording {
		t.Errorf("run.properties.note = %q, want %q", run.Properties.Note, report.FixedHybridWording)
	}
	wantSummary := map[string]int{
		"endpoints":           4,
		"observations":        5,
		"negotiatedHybrid":    1,
		"negotiatedClassical": 2,
		"handshakeFailed":     1,
		"unreachable":         0,
		"unknown":             0,
		"policyPass":          1,
		"policyFail":          1,
		"policyWaived":        1,
		"policyUnknown":       1,
	}
	if diff := cmp.Diff(wantSummary, run.Properties.Summary); diff != "" {
		t.Errorf("run.properties.summary mismatch (-want +got):\n%s", diff)
	}

	// Expected alerts from sampleDataset:
	// 1. checkout fail -> error cagility/policy-violation
	// 2. middlebox unknown finding -> warning cagility/verification-unknown
	// 3. middlebox flag possible-clienthello-size-issue -> warning cagility/clienthello-size-issue
	// Passing payments-api and waived legacy-billing must NOT emit alerts.
	if len(run.Results) != 3 {
		t.Fatalf("len(results) = %d, want 3:\n%s", len(run.Results), raw)
	}

	type wantResult struct {
		ruleID string
		level  string
		target string
	}
	gotResults := make([]wantResult, len(run.Results))
	for i, r := range run.Results {
		if len(r.Locations) != 1 {
			t.Fatalf("result[%d] len(locations) = %d, want 1", i, len(r.Locations))
		}
		if r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "policy.yaml" {
			t.Errorf("result[%d] artifactLocation.uri = %q, want %q", i, r.Locations[0].PhysicalLocation.ArtifactLocation.URI, "policy.yaml")
		}
		if r.Locations[0].PhysicalLocation.Region.StartLine != 1 {
			t.Errorf("result[%d] region.startLine = %d, want 1", i, r.Locations[0].PhysicalLocation.Region.StartLine)
		}
		if len(r.Locations[0].LogicalLocations) != 1 {
			t.Fatalf("result[%d] len(logicalLocations) = %d, want 1", i, len(r.Locations[0].LogicalLocations))
		}
		if r.PartialFingerprints["primaryLocationLineHash"] == "" {
			t.Errorf("result[%d] missing partialFingerprints.primaryLocationLineHash", i)
		}
		gotResults[i] = wantResult{
			ruleID: r.RuleID,
			level:  r.Level,
			target: r.Locations[0].LogicalLocations[0].FullyQualifiedName,
		}
	}

	wantResults := []wantResult{
		{
			ruleID: report.SARIFRulePolicyViolation,
			level:  "error",
			target: "checkout-api.payments.svc:8443",
		},
		{
			ruleID: report.SARIFRuleVerificationUnknown,
			level:  "warning",
			target: "edge-gateway.edge.svc:443",
		},
		{
			ruleID: report.SARIFRuleClientHelloSizeIssue,
			level:  "warning",
			target: "edge-gateway.edge.svc:443",
		},
	}
	if diff := cmp.Diff(wantResults, gotResults, cmp.AllowUnexported(wantResult{})); diff != "" {
		t.Errorf("SARIF results mismatch (-want +got):\n%s", diff)
	}
}

func TestWriteSARIFUnmatchedUnknownAndTLS13Diagnostic(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	targetTLS12 := model.Target{Host: "tls12.example.com", Port: 443, SNI: "tls12.example.com"}
	targetClassical := model.Target{Host: "classical.example.com", Port: 443, SNI: "classical.example.com"}

	obs := []model.Observation{
		{
			ID:         "obs-tls12-pq",
			Target:     targetTLS12,
			ProbeMode:  model.ProbeModePQOffered,
			Outcome:    model.OutcomeHandshakeFailed,
			Flags:      []string{model.FlagTLS13NotSupported},
			Error:      "remote error: tls: protocol version not supported",
			ObservedAt: ts,
		},
		{
			ID:         "obs-tls12-classical",
			Target:     targetTLS12,
			ProbeMode:  model.ProbeModeClassicalOnly,
			Outcome:    model.OutcomeHandshakeFailed,
			Flags:      []string{model.FlagTLS13NotSupported},
			Error:      "remote error: tls: protocol version not supported",
			ObservedAt: ts,
		},
		{
			// pq-only failure on a classical-only server is expected and must not produce verification-unknown.
			ID:         "obs-classical-pq-only",
			Target:     targetClassical,
			ProbeMode:  model.ProbeModePQOnly,
			Outcome:    model.OutcomeHandshakeFailed,
			Error:      "remote error: tls: handshake failure",
			ObservedAt: ts,
		},
		{
			ID:        "obs-classical-pq-offered",
			Target:    targetClassical,
			ProbeMode: model.ProbeModePQOffered,
			Outcome:   model.OutcomeNegotiatedClassical,
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "X25519",
				Codepoint: "0x001D",
			},
			ObservedAt: ts,
		},
	}

	var buf bytes.Buffer
	if err := report.WriteSARIF(&buf, obs, nil, report.SARIFOptions{ArtifactURI: "/tmp/private/targets.yaml"}); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}
	assertNoForbiddenWording(t, buf.String())

	var log parsedSARIFLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}

	// Expect exactly 2 alerts for tls12.example.com:443:
	// 1. cagility/verification-unknown (from unmatched pq-offered handshake-failed)
	// 2. cagility/tls13-not-supported (deduplicated once across modes)
	results := log.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("len(results) = %d, want 2:\n%s", len(results), buf.String())
	}
	if results[0].RuleID != report.SARIFRuleVerificationUnknown || results[0].Level != "warning" {
		t.Errorf("results[0] = (%s, %s), want (%s, warning)", results[0].RuleID, results[0].Level, report.SARIFRuleVerificationUnknown)
	}
	if results[1].RuleID != report.SARIFRuleTLS13NotSupported || results[1].Level != "warning" {
		t.Errorf("results[1] = (%s, %s), want (%s, warning)", results[1].RuleID, results[1].Level, report.SARIFRuleTLS13NotSupported)
	}
	// Absolute artifact URI should be normalized to basename so local paths do not leak.
	if gotURI := results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI; gotURI != "targets.yaml" {
		t.Errorf("artifactLocation.uri = %q, want %q", gotURI, "targets.yaml")
	}
}

func TestWriteSARIFPassingHybridEmitsNoAlerts(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	obs := []model.Observation{
		{
			ID:        "obs-hybrid",
			Target:    model.Target{Host: "hybrid.example.com", Port: 443, SNI: "hybrid.example.com"},
			ProbeMode: model.ProbeModePQOffered,
			Outcome:   model.OutcomeNegotiatedHybrid,
			NegotiatedGroup: &model.NegotiatedGroup{
				Name:      "X25519MLKEM768",
				Codepoint: "0x11EC",
			},
			ObservedAt: ts,
		},
	}
	findings := []model.Finding{
		{
			ID:            "f-pass",
			ObservationID: "obs-hybrid",
			PolicyID:      "default",
			RuleID:        "kex-hybrid",
			Status:        model.StatusPass,
			Severity:      "high",
			Reason:        "Server selects hybrid for PQ-capable clients.",
		},
	}

	var buf bytes.Buffer
	if err := report.WriteSARIF(&buf, obs, findings, report.SARIFOptions{}); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}
	raw := buf.String()
	assertNoForbiddenWording(t, raw)

	if !strings.Contains(raw, `"results": []`) {
		t.Errorf("expected empty JSON array for results, got:\n%s", raw)
	}

	var log parsedSARIFLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if len(log.Runs[0].Results) != 0 {
		t.Fatalf("expected 0 results for passing hybrid endpoint, got %d", len(log.Runs[0].Results))
	}
	if log.Runs[0].Properties.Summary["negotiatedHybrid"] != 1 {
		t.Errorf("summary.negotiatedHybrid = %d, want 1", log.Runs[0].Properties.Summary["negotiatedHybrid"])
	}
}

func TestWriteSARIFDeterministicAndRedacted(t *testing.T) {
	t.Parallel()

	obs, findings := sampleDataset()

	var first bytes.Buffer
	if err := report.WriteSARIF(&first, obs, findings, report.SARIFOptions{ToolVersion: "0.5.0"}); err != nil {
		t.Fatalf("WriteSARIF #1: %v", err)
	}

	revObs := slices.Clone(obs)
	slices.Reverse(revObs)
	revFindings := slices.Clone(findings)
	slices.Reverse(revFindings)

	var second bytes.Buffer
	if err := report.WriteSARIF(&second, revObs, revFindings, report.SARIFOptions{ToolVersion: "0.5.0"}); err != nil {
		t.Fatalf("WriteSARIF #2: %v", err)
	}

	if diff := cmp.Diff(first.String(), second.String()); diff != "" {
		t.Errorf("SARIF output is not deterministic (-first +second):\n%s", diff)
	}

	redactor, err := report.NewRedactor([]byte("sarif-test-salt"))
	if err != nil {
		t.Fatalf("NewRedactor: %v", err)
	}
	redactedFindings := redactor.RedactFindings(findings, obs)
	redactedObs := redactor.RedactObservations(obs)

	var redactedBuf bytes.Buffer
	if err := report.WriteSARIF(&redactedBuf, redactedObs, redactedFindings, report.SARIFOptions{ToolVersion: "0.5.0"}); err != nil {
		t.Fatalf("WriteSARIF redacted: %v", err)
	}
	assertNoLeakedHostnames(t, redactedBuf.String())
	assertNoForbiddenWording(t, redactedBuf.String())
}
