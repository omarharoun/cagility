// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"slices"

	"github.com/omarharoun/cagility/internal/model"
)

// ApplyCrossModeFlags enriches observations with flags derived by comparing probe modes
// for the same target. Specifically, it adds possible-clienthello-size-issue to pq-offered
// observations that failed handshake when classical-only succeeded for the same target.
func ApplyCrossModeFlags(obs []model.Observation) []model.Observation {
	classicalSucceeded := make(map[string]bool)
	for _, o := range obs {
		if o.ProbeMode != model.ProbeModeClassicalOnly {
			continue
		}
		if o.Outcome == model.OutcomeNegotiatedClassical || o.Outcome == model.OutcomeNegotiatedHybrid {
			classicalSucceeded[o.Target.CanonicalKey()] = true
		}
	}

	out := make([]model.Observation, len(obs))
	for i, o := range obs {
		o.Flags = slices.Clone(o.Flags)
		if o.ProbeMode == model.ProbeModePQOffered &&
			o.Outcome == model.OutcomeHandshakeFailed &&
			classicalSucceeded[o.Target.CanonicalKey()] {
			if !slices.Contains(o.Flags, model.FlagPossibleClientHelloSizeIssue) {
				o.Flags = append(o.Flags, model.FlagPossibleClientHelloSizeIssue)
			}
		}
		out[i] = o
	}
	return out
}
