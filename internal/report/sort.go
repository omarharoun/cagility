// SPDX-License-Identifier: Apache-2.0

// Package report formats verification observations, findings, redactions, and exit codes.
package report

import (
	"cmp"
	"slices"
	"strings"

	"github.com/omarharoun/cagility/internal/model"
)

// SortObservations stably sorts observations in-place by canonical target
// (host, port, sni, namespace, service) and then canonical probe mode order
// (pq-offered, pq-only, classical-only).
func SortObservations(obs []model.Observation) {
	slices.SortStableFunc(obs, compareObservations)
}

// SortFindings stably sorts findings in-place by observationId, policyId, ruleId, and id.
func SortFindings(findings []model.Finding) {
	slices.SortStableFunc(findings, compareFindings)
}

func compareObservations(a, b model.Observation) int {
	if c := compareTargets(a.Target, b.Target); c != 0 {
		return c
	}
	if c := cmp.Compare(model.ModeOrder(a.ProbeMode), model.ModeOrder(b.ProbeMode)); c != 0 {
		return c
	}
	if c := cmp.Compare(string(a.ProbeMode), string(b.ProbeMode)); c != 0 {
		return c
	}
	return cmp.Compare(a.ID, b.ID)
}

func compareTargets(a, b model.Target) int {
	return cmp.Or(
		cmp.Compare(strings.ToLower(a.Host), strings.ToLower(b.Host)),
		cmp.Compare(a.Port, b.Port),
		cmp.Compare(strings.ToLower(a.SNI), strings.ToLower(b.SNI)),
		cmp.Compare(strings.ToLower(a.Namespace), strings.ToLower(b.Namespace)),
		cmp.Compare(strings.ToLower(a.Service), strings.ToLower(b.Service)),
	)
}

func compareFindings(a, b model.Finding) int {
	return cmp.Or(
		cmp.Compare(a.ObservationID, b.ObservationID),
		cmp.Compare(a.PolicyID, b.PolicyID),
		cmp.Compare(a.RuleID, b.RuleID),
		cmp.Compare(a.ID, b.ID),
	)
}
