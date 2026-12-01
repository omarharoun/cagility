// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/omarharoun/cagility/internal/groups"
	"github.com/omarharoun/cagility/internal/model"
)

// PassingHybridReason is the fixed report wording for passing hybrid key-exchange checks.
const PassingHybridReason = "server selects hybrid for PQ-capable clients"

// Matches reports whether s matches target by namespace and labels.
// Empty Namespaces matches all targets; all selector Labels must match target.Labels.
func (s Selector) Matches(target model.Target) bool {
	if len(s.Namespaces) > 0 {
		if !slices.Contains(s.Namespaces, target.Namespace) {
			return false
		}
	}
	for k, want := range s.Labels {
		if target.Labels == nil {
			return false
		}
		got, ok := target.Labels[k]
		if !ok || got != want {
			return false
		}
	}
	return true
}

// Specificity returns the selector precedence score:
// number of selector labels plus 1 when namespaces is non-empty.
func (s Selector) Specificity() int {
	score := len(s.Labels)
	if len(s.Namespaces) > 0 {
		score++
	}
	return score
}

// SelectPolicy returns the matching policy with the highest selector specificity.
// Ties are broken deterministically by lexicographically smaller metadata.name.
func SelectPolicy(policies []Policy, target model.Target) (Policy, bool) {
	var best Policy
	bestScore := -1
	found := false

	for _, p := range policies {
		if !p.Spec.Selector.Matches(target) {
			continue
		}
		score := p.Spec.Selector.Specificity()
		if !found || score > bestScore || (score == bestScore && p.Metadata.Name < best.Metadata.Name) {
			best = p
			bestScore = score
			found = true
		}
	}
	return best, found
}

// Evaluate deterministically evaluates policies against primary pq-offered observations at clock time now.
//
// Diagnostic comparison modes (pq-only and classical-only) are ignored so they do not generate
// false keyExchange failures when testing server fallback behavior.
// Any observation with outcome unknown, handshake-failed, or unreachable always yields status unknown
// even when a matching waiver exists (fail closed).
func Evaluate(policies []Policy, observations []model.Observation, now time.Time) ([]model.Finding, error) {
	for i, p := range policies {
		if err := Validate(p); err != nil {
			return nil, fmt.Errorf("policy %d (%q): %w", i, p.Metadata.Name, err)
		}
	}

	type sortableFinding struct {
		targetKey string
		finding   model.Finding
	}

	results := make([]sortableFinding, 0)
	for _, obs := range observations {
		// Policy rules apply to primary pq-offered observations only; pq-only and classical-only
		// are diagnostic comparison probes whose failures or classical selections are expected.
		if obs.ProbeMode != model.ProbeModePQOffered {
			continue
		}

		pol, matched := SelectPolicy(policies, obs.Target)
		if !matched {
			continue
		}

		targetKey := obs.Target.CanonicalKey()
		for _, rule := range pol.Spec.Rules {
			status, reason := evaluateRule(obs, rule, pol.Spec.Waivers, now)
			finding := model.Finding{
				ID:            model.ComputeFindingID(obs.ID, pol.Metadata.Name, rule.ID),
				ObservationID: obs.ID,
				PolicyID:      pol.Metadata.Name,
				RuleID:        rule.ID,
				Status:        status,
				Severity:      rule.Severity,
				Reason:        reason,
			}
			results = append(results, sortableFinding{
				targetKey: targetKey,
				finding:   finding,
			})
		}
	}

	slices.SortStableFunc(results, func(a, b sortableFinding) int {
		if a.targetKey != b.targetKey {
			return strings.Compare(a.targetKey, b.targetKey)
		}
		if a.finding.ObservationID != b.finding.ObservationID {
			return strings.Compare(a.finding.ObservationID, b.finding.ObservationID)
		}
		if a.finding.PolicyID != b.finding.PolicyID {
			return strings.Compare(a.finding.PolicyID, b.finding.PolicyID)
		}
		if a.finding.RuleID != b.finding.RuleID {
			return strings.Compare(a.finding.RuleID, b.finding.RuleID)
		}
		return strings.Compare(a.finding.ID, b.finding.ID)
	})

	findings := make([]model.Finding, len(results))
	for i, r := range results {
		findings[i] = r.finding
	}
	return findings, nil
}

func evaluateRule(obs model.Observation, rule Rule, waivers []Waiver, now time.Time) (model.FindingStatus, string) {
	if !isCompletedHandshake(obs.Outcome) {
		return model.StatusUnknown, unknownOutcomeReason(obs.Outcome)
	}

	outcome, reason := evaluateRequirement(obs, rule.Require)
	if outcome != model.StatusFail {
		return outcome, reason
	}

	activeWaiver, expiredDate, hasActive, hasExpired := matchWaiver(waivers, rule.ID, obs.Target, now)
	if hasActive {
		return model.StatusWaived, fmt.Sprintf("%s; waived until %s: %s", reason, activeWaiver.Expires, activeWaiver.Reason)
	}
	if hasExpired {
		return model.StatusFail, fmt.Sprintf("%s (waiver expired on %s)", reason, expiredDate)
	}
	return model.StatusFail, reason
}

func isCompletedHandshake(outcome model.Outcome) bool {
	return outcome == model.OutcomeNegotiatedHybrid || outcome == model.OutcomeNegotiatedClassical
}

func unknownOutcomeReason(outcome model.Outcome) string {
	switch outcome {
	case model.OutcomeUnreachable:
		return "target is unreachable; cryptographic posture is unknown"
	case model.OutcomeHandshakeFailed:
		return "TLS handshake failed; cryptographic posture is unknown"
	case model.OutcomeUnknown:
		return "probe did not determine a TLS key-exchange group; posture is unknown"
	default:
		return fmt.Sprintf("probe outcome %q is not a completed handshake; posture is unknown", outcome)
	}
}

func evaluateRequirement(obs model.Observation, req RuleRequirement) (model.FindingStatus, string) {
	var passReasons []string

	if req.KeyExchange != "" {
		status, reason := evaluateKeyExchange(obs, req.KeyExchange)
		if status != model.StatusPass {
			return status, reason
		}
		passReasons = append(passReasons, reason)
	}

	if req.TLSMinVersion != "" {
		status, reason := evaluateTLSMinVersion(obs, req.TLSMinVersion)
		if status != model.StatusPass {
			return status, reason
		}
		passReasons = append(passReasons, reason)
	}

	if len(req.AllowedGroups) > 0 {
		status, reason := evaluateAllowedGroups(obs, req.AllowedGroups)
		if status != model.StatusPass {
			return status, reason
		}
		passReasons = append(passReasons, reason)
	}

	if len(req.DeniedGroups) > 0 {
		status, reason := evaluateDeniedGroups(obs, req.DeniedGroups)
		if status != model.StatusPass {
			return status, reason
		}
		passReasons = append(passReasons, reason)
	}

	return model.StatusPass, strings.Join(passReasons, "; ")
}

func evaluateKeyExchange(obs model.Observation, mode string) (model.FindingStatus, string) {
	// If a negotiated group is recorded, cross-check it against the outcome to fail closed on inconsistency.
	if obs.NegotiatedGroup != nil && (obs.NegotiatedGroup.Name != "" || obs.NegotiatedGroup.Codepoint != "") {
		grp, ok := resolveObservationGroup(obs.NegotiatedGroup)
		if ok && obs.Outcome == model.OutcomeNegotiatedHybrid && !grp.Hybrid {
			return model.StatusUnknown, fmt.Sprintf("observation outcome %q conflicts with classical group %s", obs.Outcome, grp.Name)
		}
	}

	switch mode {
	case KeyExchangeHybrid:
		if obs.Outcome == model.OutcomeNegotiatedHybrid {
			return model.StatusPass, PassingHybridReason
		}
		return model.StatusFail, fmt.Sprintf("server negotiated classical group %s instead of a hybrid group", formatObservationGroup(obs.NegotiatedGroup))
	case KeyExchangeClassicalAllowed:
		if obs.Outcome == model.OutcomeNegotiatedHybrid {
			return model.StatusPass, PassingHybridReason
		}
		return model.StatusPass, fmt.Sprintf("server negotiated classical group %s, which is permitted by policy", formatObservationGroup(obs.NegotiatedGroup))
	default:
		return model.StatusUnknown, fmt.Sprintf("unsupported keyExchange requirement %q", mode)
	}
}

func evaluateTLSMinVersion(obs model.Observation, minVersion string) (model.FindingStatus, string) {
	wantCode, err := parseTLSVersion(minVersion)
	if err != nil {
		return model.StatusUnknown, fmt.Sprintf("invalid policy tlsMinVersion %q", minVersion)
	}
	if strings.TrimSpace(obs.TLSVersion) == "" {
		return model.StatusUnknown, "observation did not report a TLS version"
	}
	gotCode, err := parseTLSVersion(obs.TLSVersion)
	if err != nil {
		return model.StatusUnknown, fmt.Sprintf("observation reported unrecognized TLS version %q", obs.TLSVersion)
	}
	if gotCode >= wantCode {
		return model.StatusPass, fmt.Sprintf("negotiated TLS %s meets minimum version %s", obs.TLSVersion, minVersion)
	}
	return model.StatusFail, fmt.Sprintf("negotiated TLS %s is below minimum version %s", obs.TLSVersion, minVersion)
}

func evaluateAllowedGroups(obs model.Observation, allowed []string) (model.FindingStatus, string) {
	grp, ok := resolveObservationGroup(obs.NegotiatedGroup)
	if !ok {
		return model.StatusUnknown, "observation did not report a valid negotiated group"
	}

	allowedSet := make(map[uint16]struct{}, len(allowed))
	for _, entry := range allowed {
		resolved, err := resolveGroupSpec(entry)
		if err != nil {
			return model.StatusUnknown, fmt.Sprintf("invalid allowedGroups entry %q", entry)
		}
		allowedSet[resolved.Codepoint] = struct{}{}
	}

	if _, found := allowedSet[grp.Codepoint]; found {
		if grp.Hybrid {
			return model.StatusPass, fmt.Sprintf("%s (%s %s is in allowedGroups)", PassingHybridReason, grp.Name, grp.Hex)
		}
		return model.StatusPass, fmt.Sprintf("negotiated group %s (%s) is in allowedGroups", grp.Name, grp.Hex)
	}
	return model.StatusFail, fmt.Sprintf("negotiated group %s (%s) is not in allowedGroups", grp.Name, grp.Hex)
}

func evaluateDeniedGroups(obs model.Observation, denied []string) (model.FindingStatus, string) {
	grp, ok := resolveObservationGroup(obs.NegotiatedGroup)
	if !ok {
		return model.StatusUnknown, "observation did not report a valid negotiated group"
	}

	deniedSet := make(map[uint16]struct{}, len(denied))
	for _, entry := range denied {
		resolved, err := resolveGroupSpec(entry)
		if err != nil {
			return model.StatusUnknown, fmt.Sprintf("invalid deniedGroups entry %q", entry)
		}
		deniedSet[resolved.Codepoint] = struct{}{}
	}

	if _, found := deniedSet[grp.Codepoint]; found {
		return model.StatusFail, fmt.Sprintf("negotiated group %s (%s) is denied by policy", grp.Name, grp.Hex)
	}
	return model.StatusPass, fmt.Sprintf("negotiated group %s (%s) is not in deniedGroups", grp.Name, grp.Hex)
}

func resolveObservationGroup(ng *model.NegotiatedGroup) (groups.Group, bool) {
	if ng == nil {
		return groups.Group{}, false
	}
	if cp := strings.TrimSpace(ng.Codepoint); cp != "" {
		if g, err := resolveGroupSpec(cp); err == nil {
			return g, true
		}
	}
	if name := strings.TrimSpace(ng.Name); name != "" {
		if g, err := resolveGroupSpec(name); err == nil {
			return g, true
		}
	}
	return groups.Group{}, false
}

func formatObservationGroup(ng *model.NegotiatedGroup) string {
	if ng == nil {
		return "unknown"
	}
	name := strings.TrimSpace(ng.Name)
	cp := strings.TrimSpace(ng.Codepoint)
	switch {
	case name != "" && cp != "":
		return fmt.Sprintf("%s (%s)", name, cp)
	case name != "":
		return name
	case cp != "":
		return cp
	default:
		return "unknown"
	}
}

func matchWaiver(waivers []Waiver, ruleID string, target model.Target, now time.Time) (Waiver, string, bool, bool) {
	nowUTC := now.UTC()
	var (
		hasActive   bool
		active      Waiver
		hasExpired  bool
		expiredDate string
	)

	for _, w := range waivers {
		if w.Rule != ruleID || !waiverMatchesTarget(target, w.Target) {
			continue
		}
		expiryDate, err := parseExpiryDate(w.Expires)
		if err != nil {
			continue
		}
		// A waiver remains active through the end of its expiry UTC calendar day.
		expiryExclusiveEnd := expiryDate.UTC().AddDate(0, 0, 1)
		if nowUTC.Before(expiryExclusiveEnd) {
			if !hasActive {
				active = w
				hasActive = true
			}
		} else {
			hasExpired = true
			expiredDate = strings.TrimSpace(w.Expires)
		}
	}
	return active, expiredDate, hasActive, hasExpired
}

func waiverMatchesTarget(target model.Target, waiverTarget string) bool {
	want := strings.TrimSpace(waiverTarget)
	if want == "" {
		return false
	}

	candidates := []string{
		target.Address(),
		target.DisplayName(),
	}
	if target.Service != "" {
		candidates = append(candidates, target.Service)
		if target.Port > 0 {
			candidates = append(candidates, target.Service+":"+strconv.Itoa(target.Port))
		}
		if target.Namespace != "" {
			candidates = append(candidates, target.Service+"."+target.Namespace+".svc")
		}
	}

	for _, c := range candidates {
		if strings.EqualFold(c, want) {
			return true
		}
	}
	return false
}
