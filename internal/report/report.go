// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/omarharoun/cagility/internal/model"
)

// FixedHybridWording is the mandatory phrasing describing negotiated-hybrid results.
const FixedHybridWording = "server selects hybrid for PQ-capable clients"

// Process exit codes defined by the cagility v0.1 specification.
const (
	ExitPass            = 0
	ExitFail            = 1
	ExitUnknownStrict   = 2
	ExitUsageOrInternal = 3
)

// ExitCode computes the CLI exit code from observations, policy findings, and --strict mode.
// Precedence: fail (1) > unknown under --strict (2) > pass (0).
func ExitCode(obs []model.Observation, findings []model.Finding, strict bool) int {
	for _, f := range findings {
		if f.Status == model.StatusFail {
			return ExitFail
		}
	}
	if strict {
		for _, f := range findings {
			if f.Status == model.StatusUnknown {
				return ExitUnknownStrict
			}
		}
		// Inspect primary pq-offered observations for all targets (including those unmatched
		// by any policy). Diagnostic pq-only probes legitimately fail on classical-only servers
		// and must not trigger exit code 2.
		for _, o := range obs {
			if o.ProbeMode != model.ProbeModePQOffered {
				continue
			}
			switch o.Outcome {
			case model.OutcomeUnknown, model.OutcomeHandshakeFailed, model.OutcomeUnreachable:
				return ExitUnknownStrict
			}
		}
	}
	return ExitPass
}

// WriteObservationsJSONL writes sorted observations as newline-delimited JSON objects.
func WriteObservationsJSONL(w io.Writer, obs []model.Observation) error {
	sorted := slices.Clone(obs)
	SortObservations(sorted)

	for i, o := range sorted {
		line, err := json.Marshal(o)
		if err != nil {
			return fmt.Errorf("marshal observation %d (%s): %w", i, o.ID, err)
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			return fmt.Errorf("write observation %d (%s): %w", i, o.ID, err)
		}
	}
	return nil
}

// WriteFindingsJSON writes sorted findings as pretty-printed JSON.
func WriteFindingsJSON(w io.Writer, findings []model.Finding) error {
	sorted := slices.Clone(findings)
	if sorted == nil {
		sorted = []model.Finding{}
	}
	SortFindings(sorted)

	data, err := json.MarshalIndent(sorted, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal findings: %w", err)
	}
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write findings: %w", err)
	}
	return nil
}

// WriteSummaryTable writes a deterministic, aligned terminal summary table of observations and policy statuses.
func WriteSummaryTable(w io.Writer, obs []model.Observation, findings []model.Finding) error {
	sortedObs := slices.Clone(obs)
	SortObservations(sortedObs)

	policyStatusByObs := summarizePolicyStatus(findings)

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "TARGET\tMODE\tOUTCOME\tGROUP\tCERT\tPOLICY\tNOTES"); err != nil {
		return fmt.Errorf("write summary table header: %w", err)
	}

	for _, o := range sortedObs {
		groupStr := formatGroup(o.NegotiatedGroup)
		certStr := dashIfEmpty(o.CertAlgorithm)
		policyStr := policyStatusByObs[o.ID]
		if policyStr == "" {
			policyStr = "-"
		}
		notesStr := formatNotes(o)

		if _, err := fmt.Fprintf(
			tw,
			"%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			o.Target.DisplayName(),
			o.ProbeMode,
			o.Outcome,
			groupStr,
			certStr,
			policyStr,
			notesStr,
		); err != nil {
			return fmt.Errorf("write summary table row for %s: %w", o.ID, err)
		}
	}

	if err := tw.Flush(); err != nil {
		return fmt.Errorf("flush summary table: %w", err)
	}

	if _, err := fmt.Fprintf(w, "\nNote: %s.\n", FixedHybridWording); err != nil {
		return fmt.Errorf("write summary table note: %w", err)
	}
	return nil
}

func summarizePolicyStatus(findings []model.Finding) map[string]string {
	rank := map[model.FindingStatus]int{
		model.StatusPass:    1,
		model.StatusWaived:  2,
		model.StatusUnknown: 3,
		model.StatusFail:    4,
	}
	best := make(map[string]model.FindingStatus, len(findings))
	for _, f := range findings {
		cur, exists := best[f.ObservationID]
		if !exists || rank[f.Status] > rank[cur] {
			best[f.ObservationID] = f.Status
		}
	}
	out := make(map[string]string, len(best))
	for id, st := range best {
		out[id] = string(st)
	}
	return out
}

func formatGroup(g *model.NegotiatedGroup) string {
	if g == nil || g.Name == "" {
		return "-"
	}
	if g.Codepoint != "" {
		return fmt.Sprintf("%s (%s)", g.Name, g.Codepoint)
	}
	return g.Name
}

func formatNotes(o model.Observation) string {
	var parts []string
	if o.Outcome == model.OutcomeNegotiatedHybrid {
		parts = append(parts, FixedHybridWording)
	}
	if len(o.Flags) > 0 {
		flags := slices.Clone(o.Flags)
		slices.Sort(flags)
		parts = append(parts, strings.Join(flags, ", "))
	}
	if o.Error != "" {
		cleanErr := strings.Join(strings.Fields(o.Error), " ")
		parts = append(parts, cleanErr)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
