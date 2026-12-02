// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/report"
)

func TestWriteMarkdownFullDataset(t *testing.T) {
	t.Parallel()

	obs, findings := sampleDataset()
	obs = append(obs, model.Observation{
		ID:         "obs-tls12",
		Target:     model.Target{Host: "old.example.com", Port: 443, SNI: "old.example.com"},
		ProbeMode:  model.ProbeModePQOffered,
		Outcome:    model.OutcomeHandshakeFailed,
		Flags:      []string{model.FlagTLS13NotSupported},
		Error:      "tls: protocol version not supported | fallback disabled\nretry failed",
		ObservedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
	})

	var buf bytes.Buffer
	if err := report.WriteMarkdown(&buf, obs, findings); err != nil {
		t.Fatalf("WriteMarkdown: %v", err)
	}

	got := buf.String()
	assertNoForbiddenWording(t, got)

	requiredSnippets := []string{
		"# cagility TLS Verification Summary",
		"## Overview",
		"| Endpoints | 5 |",
		"| Hybrid-selected | 1 |",
		"| Classical | 2 |",
		"| Handshake failed | 2 |",
		"| Unreachable | 0 |",
		"| Unknown | 0 |",
		"| Policy pass | 1 |",
		"| Policy fail | 1 |",
		"| Policy waived | 1 |",
		"| Policy unknown | 1 |",
		"## Diagnostics",
		"**possible-clienthello-size-issue**: `edge-gateway.edge.svc:443`",
		"**tls13-not-supported**: `old.example.com:443`",
		"## Observations",
		"| Target | Mode | Outcome | Group | Cert | Policy | Notes |",
		`tls: protocol version not supported \| fallback disabled retry failed`,
		"Note: server selects hybrid for PQ-capable clients.",
	}
	for _, want := range requiredSnippets {
		if !strings.Contains(got, want) {
			t.Errorf("markdown summary missing %q:\n%s", want, got)
		}
	}
}

func TestWriteMarkdownOmitsDiagnosticsWhenNonePresent(t *testing.T) {
	t.Parallel()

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
		},
	}

	var buf bytes.Buffer
	if err := report.WriteMarkdown(&buf, obs, nil); err != nil {
		t.Fatalf("WriteMarkdown: %v", err)
	}
	got := buf.String()
	assertNoForbiddenWording(t, got)

	if strings.Contains(got, "## Diagnostics") {
		t.Errorf("expected no Diagnostics section when no flags exist:\n%s", got)
	}
	if !strings.Contains(got, "Note: "+report.FixedHybridWording+".") {
		t.Errorf("missing mandatory fixed wording note:\n%s", got)
	}
}

func TestWriteMarkdownDeterministicAndRedacted(t *testing.T) {
	t.Parallel()

	obs, findings := sampleDataset()

	var first bytes.Buffer
	if err := report.WriteMarkdown(&first, obs, findings); err != nil {
		t.Fatalf("WriteMarkdown #1: %v", err)
	}

	revObs := slices.Clone(obs)
	slices.Reverse(revObs)
	revFindings := slices.Clone(findings)
	slices.Reverse(revFindings)

	var second bytes.Buffer
	if err := report.WriteMarkdown(&second, revObs, revFindings); err != nil {
		t.Fatalf("WriteMarkdown #2: %v", err)
	}

	if diff := cmp.Diff(first.String(), second.String()); diff != "" {
		t.Errorf("Markdown output is not deterministic (-first +second):\n%s", diff)
	}

	redactor, err := report.NewRedactor([]byte("md-test-salt"))
	if err != nil {
		t.Fatalf("NewRedactor: %v", err)
	}
	redactedFindings := redactor.RedactFindings(findings, obs)
	redactedObs := redactor.RedactObservations(obs)

	var redactedBuf bytes.Buffer
	if err := report.WriteMarkdown(&redactedBuf, redactedObs, redactedFindings); err != nil {
		t.Fatalf("WriteMarkdown redacted: %v", err)
	}
	assertNoLeakedHostnames(t, redactedBuf.String())
	assertNoForbiddenWording(t, redactedBuf.String())
}
