// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/omarharoun/cagility/internal/model"
)

// WriteMarkdown writes a deterministic GitHub-flavored Markdown summary report
// suitable for CLI output (--format markdown) and GitHub Actions job summaries.
func WriteMarkdown(w io.Writer, obs []model.Observation, findings []model.Finding) error {
	sortedObs := slices.Clone(obs)
	SortObservations(sortedObs)

	sortedFindings := slices.Clone(findings)
	SortFindings(sortedFindings)

	counts := computeSummaryCounts(sortedObs, sortedFindings)
	policyStatusByObs := summarizePolicyStatus(sortedFindings)

	var b strings.Builder
	b.WriteString("# cagility TLS Verification Summary\n\n")
	b.WriteString("## Overview\n\n")
	b.WriteString("| Metric | Count |\n")
	b.WriteString("| --- | ---: |\n")
	fmt.Fprintf(&b, "| Endpoints | %d |\n", counts.Endpoints)
	fmt.Fprintf(&b, "| Hybrid-selected | %d |\n", counts.NegotiatedHybrid)
	fmt.Fprintf(&b, "| Classical | %d |\n", counts.NegotiatedClassical)
	fmt.Fprintf(&b, "| Handshake failed | %d |\n", counts.HandshakeFailed)
	fmt.Fprintf(&b, "| Unreachable | %d |\n", counts.Unreachable)
	fmt.Fprintf(&b, "| Unknown | %d |\n", counts.Unknown)
	fmt.Fprintf(&b, "| Policy pass | %d |\n", counts.PolicyPass)
	fmt.Fprintf(&b, "| Policy fail | %d |\n", counts.PolicyFail)
	fmt.Fprintf(&b, "| Policy waived | %d |\n", counts.PolicyWaived)
	fmt.Fprintf(&b, "| Policy unknown | %d |\n", counts.PolicyUnknown)

	clientHelloTargets, tls13Targets := collectDiagnosticTargets(sortedObs)
	if len(clientHelloTargets) > 0 || len(tls13Targets) > 0 {
		b.WriteString("\n## Diagnostics\n\n")
		if len(clientHelloTargets) > 0 {
			fmt.Fprintf(
				&b,
				"- **%s**: %s — handshake failed in `pq-offered` mode while `classical-only` succeeded (inspect middleboxes or firewalls for ClientHello size limits).\n",
				model.FlagPossibleClientHelloSizeIssue,
				formatTargetCodeList(clientHelloTargets),
			)
		}
		if len(tls13Targets) > 0 {
			fmt.Fprintf(
				&b,
				"- **%s**: %s — endpoint did not negotiate TLS 1.3.\n",
				model.FlagTLS13NotSupported,
				formatTargetCodeList(tls13Targets),
			)
		}
	}

	b.WriteString("\n## Observations\n\n")
	b.WriteString("| Target | Mode | Outcome | Group | Cert | Policy | Notes |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")

	for _, o := range sortedObs {
		policyStr := policyStatusByObs[o.ID]
		if policyStr == "" {
			policyStr = "-"
		}
		fmt.Fprintf(
			&b,
			"| %s | %s | %s | %s | %s | %s | %s |\n",
			escapeMarkdownCell(o.Target.DisplayName()),
			escapeMarkdownCell(string(o.ProbeMode)),
			escapeMarkdownCell(string(o.Outcome)),
			escapeMarkdownCell(formatGroup(o.NegotiatedGroup)),
			escapeMarkdownCell(dashIfEmpty(o.CertAlgorithm)),
			escapeMarkdownCell(policyStr),
			escapeMarkdownCell(formatNotes(o)),
		)
	}

	fmt.Fprintf(&b, "\nNote: %s.\n", FixedHybridWording)

	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write markdown summary: %w", err)
	}
	return nil
}

func collectDiagnosticTargets(sortedObs []model.Observation) (clientHelloTargets, tls13Targets []string) {
	seenCH := make(map[string]bool)
	seenTLS := make(map[string]bool)
	for _, o := range sortedObs {
		name := o.Target.DisplayName()
		for _, f := range o.Flags {
			switch f {
			case model.FlagPossibleClientHelloSizeIssue:
				if !seenCH[name] {
					seenCH[name] = true
					clientHelloTargets = append(clientHelloTargets, name)
				}
			case model.FlagTLS13NotSupported:
				if !seenTLS[name] {
					seenTLS[name] = true
					tls13Targets = append(tls13Targets, name)
				}
			}
		}
	}
	slices.Sort(clientHelloTargets)
	slices.Sort(tls13Targets)
	return clientHelloTargets, tls13Targets
}

func formatTargetCodeList(targets []string) string {
	formatted := make([]string, len(targets))
	for i, t := range targets {
		formatted[i] = "`" + strings.ReplaceAll(t, "`", "") + "`"
	}
	return strings.Join(formatted, ", ")
}

func escapeMarkdownCell(s string) string {
	cleaned := cleanSingleLine(s)
	cleaned = strings.ReplaceAll(cleaned, "|", `\|`)
	return cleaned
}
