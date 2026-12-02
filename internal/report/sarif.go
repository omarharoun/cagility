// SPDX-License-Identifier: Apache-2.0

package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/omarharoun/cagility/internal/model"
)

// SARIF 2.1.0 schema and tool metadata constants.
const (
	SARIFSchemaURI   = "https://json.schemastore.org/sarif-2.1.0.json"
	SARIFVersion     = "2.1.0"
	SARIFToolName    = "cagility"
	SARIFToolInfoURI = "https://github.com/omarharoun/cagility"
)

// SARIF rule identifiers emitted by cagility.
const (
	SARIFRulePolicyViolation      = "cagility/policy-violation"
	SARIFRuleVerificationUnknown  = "cagility/verification-unknown"
	SARIFRuleClientHelloSizeIssue = "cagility/clienthello-size-issue"
	SARIFRuleTLS13NotSupported    = "cagility/tls13-not-supported"
)

// SARIFOptions configures optional metadata included in a SARIF 2.1.0 log.
type SARIFOptions struct {
	ToolVersion string
	ArtifactURI string
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties *sarifRunProps `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	ShortDescription     sarifMessage    `json:"shortDescription"`
	FullDescription      sarifMessage    `json:"fullDescription"`
	Help                 sarifMessage    `json:"help"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
	Properties           map[string]any  `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

type sarifRunProps struct {
	Note    string        `json:"note"`
	Summary summaryCounts `json:"summary"`
}

type summaryCounts struct {
	Endpoints           int `json:"endpoints"`
	Observations        int `json:"observations"`
	NegotiatedHybrid    int `json:"negotiatedHybrid"`
	NegotiatedClassical int `json:"negotiatedClassical"`
	HandshakeFailed     int `json:"handshakeFailed"`
	Unreachable         int `json:"unreachable"`
	Unknown             int `json:"unknown"`
	PolicyPass          int `json:"policyPass"`
	PolicyFail          int `json:"policyFail"`
	PolicyWaived        int `json:"policyWaived"`
	PolicyUnknown       int `json:"policyUnknown"`
}

// WriteSARIF writes a deterministic SARIF 2.1.0 JSON report for observations and policy findings.
// Passing negotiated-hybrid endpoints and passing/waived findings do not emit alerts; summary
// counts and the mandatory fixed wording note are attached to run properties.
func WriteSARIF(w io.Writer, obs []model.Observation, findings []model.Finding, opts SARIFOptions) error {
	sortedObs := slices.Clone(obs)
	SortObservations(sortedObs)

	sortedFindings := slices.Clone(findings)
	SortFindings(sortedFindings)

	obsByID := make(map[string]model.Observation, len(sortedObs))
	for _, o := range sortedObs {
		obsByID[o.ID] = o
	}

	artifactURI := normalizeSARIFArtifactURI(opts.ArtifactURI)
	toolVersion := strings.TrimSpace(opts.ToolVersion)

	results := make([]sarifResult, 0)
	unknownCoveredObs := make(map[string]bool)

	for _, f := range sortedFindings {
		switch f.Status {
		case model.StatusFail:
			o, hasObs := obsByID[f.ObservationID]
			targetName := findingTargetDisplayName(f, o, hasObs)
			msg := formatSARIFPolicyMessage(f, targetName)
			props := map[string]any{
				"findingId":     f.ID,
				"observationId": f.ObservationID,
				"policyId":      f.PolicyID,
				"ruleId":        f.RuleID,
				"severity":      f.Severity,
				"status":        string(f.Status),
			}
			if hasObs {
				attachObservationProps(props, o)
			}
			results = append(results, sarifResult{
				RuleID:    SARIFRulePolicyViolation,
				Level:     "error",
				Message:   sarifMessage{Text: msg},
				Locations: buildSARIFLocations(artifactURI, targetName),
				PartialFingerprints: map[string]string{
					"primaryLocationLineHash": sarifFingerprint(SARIFRulePolicyViolation, targetName, f.PolicyID, f.RuleID),
				},
				Properties: props,
			})

		case model.StatusUnknown:
			unknownCoveredObs[f.ObservationID] = true
			o, hasObs := obsByID[f.ObservationID]
			targetName := findingTargetDisplayName(f, o, hasObs)
			msg := formatSARIFPolicyMessage(f, targetName)
			props := map[string]any{
				"findingId":     f.ID,
				"observationId": f.ObservationID,
				"policyId":      f.PolicyID,
				"ruleId":        f.RuleID,
				"severity":      f.Severity,
				"status":        string(f.Status),
			}
			if hasObs {
				attachObservationProps(props, o)
			}
			results = append(results, sarifResult{
				RuleID:    SARIFRuleVerificationUnknown,
				Level:     "warning",
				Message:   sarifMessage{Text: msg},
				Locations: buildSARIFLocations(artifactURI, targetName),
				PartialFingerprints: map[string]string{
					"primaryLocationLineHash": sarifFingerprint(SARIFRuleVerificationUnknown, targetName, f.PolicyID, f.RuleID),
				},
				Properties: props,
			})

		case model.StatusPass, model.StatusWaived:
			// Actionable SARIF output omits passing and waived findings.
		}
	}

	seenFlags := make(map[string]bool)
	for _, o := range sortedObs {
		targetName := o.Target.DisplayName()

		if o.ProbeMode == model.ProbeModePQOffered && !unknownCoveredObs[o.ID] {
			switch o.Outcome {
			case model.OutcomeUnknown, model.OutcomeHandshakeFailed, model.OutcomeUnreachable:
				msg := fmt.Sprintf("TLS verification for %s (%s) ended with outcome %s.", targetName, o.ProbeMode, o.Outcome)
				if cleanErr := cleanSingleLine(o.Error); cleanErr != "" {
					msg = fmt.Sprintf("TLS verification for %s (%s) ended with outcome %s: %s", targetName, o.ProbeMode, o.Outcome, cleanErr)
				}
				props := map[string]any{
					"observationId": o.ID,
				}
				attachObservationProps(props, o)
				results = append(results, sarifResult{
					RuleID:    SARIFRuleVerificationUnknown,
					Level:     "warning",
					Message:   sarifMessage{Text: msg},
					Locations: buildSARIFLocations(artifactURI, targetName),
					PartialFingerprints: map[string]string{
						"primaryLocationLineHash": sarifFingerprint(SARIFRuleVerificationUnknown, targetName, string(o.ProbeMode), string(o.Outcome)),
					},
					Properties: props,
				})
			}
		}

		flags := slices.Clone(o.Flags)
		slices.Sort(flags)
		for _, fl := range flags {
			dedupeKey := o.Target.CanonicalKey() + "|" + fl
			if seenFlags[dedupeKey] {
				continue
			}

			switch fl {
			case model.FlagPossibleClientHelloSizeIssue:
				seenFlags[dedupeKey] = true
				props := map[string]any{
					"observationId": o.ID,
					"flag":          fl,
				}
				attachObservationProps(props, o)
				results = append(results, sarifResult{
					RuleID:    SARIFRuleClientHelloSizeIssue,
					Level:     "warning",
					Message:   sarifMessage{Text: fmt.Sprintf("Target %s failed TLS handshake when offering hybrid post-quantum groups (pq-offered) but succeeded in classical-only mode; inspect middleboxes or firewalls for ClientHello size limits.", targetName)},
					Locations: buildSARIFLocations(artifactURI, targetName),
					PartialFingerprints: map[string]string{
						"primaryLocationLineHash": sarifFingerprint(SARIFRuleClientHelloSizeIssue, targetName, fl),
					},
					Properties: props,
				})

			case model.FlagTLS13NotSupported:
				seenFlags[dedupeKey] = true
				props := map[string]any{
					"observationId": o.ID,
					"flag":          fl,
				}
				attachObservationProps(props, o)
				results = append(results, sarifResult{
					RuleID:    SARIFRuleTLS13NotSupported,
					Level:     "warning",
					Message:   sarifMessage{Text: fmt.Sprintf("Target %s does not appear to support TLS 1.3; post-quantum hybrid key exchange requires TLS 1.3.", targetName)},
					Locations: buildSARIFLocations(artifactURI, targetName),
					PartialFingerprints: map[string]string{
						"primaryLocationLineHash": sarifFingerprint(SARIFRuleTLS13NotSupported, targetName, fl),
					},
					Properties: props,
				})
			}
		}
	}

	slices.SortStableFunc(results, compareSARIFResults)

	log := sarifLog{
		Schema:  SARIFSchemaURI,
		Version: SARIFVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           SARIFToolName,
						Version:        toolVersion,
						InformationURI: SARIFToolInfoURI,
						Rules:          defaultSARIFRules(),
					},
				},
				Results: results,
				Properties: &sarifRunProps{
					Note:    FixedHybridWording,
					Summary: computeSummaryCounts(sortedObs, sortedFindings),
				},
			},
		},
	}

	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal SARIF log: %w", err)
	}
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write SARIF log: %w", err)
	}
	return nil
}

func defaultSARIFRules() []sarifRule {
	return []sarifRule{
		{
			ID:   SARIFRulePolicyViolation,
			Name: "PolicyViolation",
			ShortDescription: sarifMessage{
				Text: "TLS endpoint failed post-quantum key-exchange policy evaluation",
			},
			FullDescription: sarifMessage{
				Text: "The probed TLS 1.3 endpoint did not satisfy an active cagility policy rule.",
			},
			Help: sarifMessage{
				Text: "Update the endpoint TLS 1.3 key-exchange configuration so the server selects hybrid for PQ-capable clients, or record a time-bounded policy waiver.",
			},
			DefaultConfiguration: sarifRuleConfig{Level: "error"},
			Properties: map[string]any{
				"tags":      []string{"cryptography", "tls", "post-quantum", "policy"},
				"precision": "high",
			},
		},
		{
			ID:   SARIFRuleVerificationUnknown,
			Name: "VerificationUnknown",
			ShortDescription: sarifMessage{
				Text: "TLS key-exchange posture could not be verified",
			},
			FullDescription: sarifMessage{
				Text: "The verifier could not complete a TLS 1.3 handshake or could not identify the negotiated key-exchange group. Unknown results are never rounded up.",
			},
			Help: sarifMessage{
				Text: "Check endpoint reachability, SNI, and TLS 1.3 availability, then re-run cagility verify.",
			},
			DefaultConfiguration: sarifRuleConfig{Level: "warning"},
			Properties: map[string]any{
				"tags":      []string{"cryptography", "tls", "post-quantum"},
				"precision": "high",
			},
		},
		{
			ID:   SARIFRuleClientHelloSizeIssue,
			Name: "ClientHelloSizeIssue",
			ShortDescription: sarifMessage{
				Text: "Possible ClientHello size or middlebox intolerance",
			},
			FullDescription: sarifMessage{
				Text: "The endpoint failed a TLS handshake when hybrid post-quantum groups were offered (pq-offered) while succeeding in classical-only mode.",
			},
			Help: sarifMessage{
				Text: "Inspect load balancers, firewalls, and TLS proxies along the path for ClientHello record size or fragmentation limits.",
			},
			DefaultConfiguration: sarifRuleConfig{Level: "warning"},
			Properties: map[string]any{
				"tags":      []string{"cryptography", "tls", "post-quantum", "diagnostics"},
				"precision": "medium",
			},
		},
		{
			ID:   SARIFRuleTLS13NotSupported,
			Name: "TLS13NotSupported",
			ShortDescription: sarifMessage{
				Text: "Endpoint does not support TLS 1.3",
			},
			FullDescription: sarifMessage{
				Text: "The server did not negotiate TLS 1.3. Hybrid post-quantum key exchange verified by cagility requires TLS 1.3.",
			},
			Help: sarifMessage{
				Text: "Enable TLS 1.3 on the server or gateway before configuring hybrid post-quantum key-exchange groups.",
			},
			DefaultConfiguration: sarifRuleConfig{Level: "warning"},
			Properties: map[string]any{
				"tags":      []string{"cryptography", "tls", "post-quantum", "diagnostics"},
				"precision": "high",
			},
		},
	}
}

func sarifRuleOrder(ruleID string) int {
	switch ruleID {
	case SARIFRulePolicyViolation:
		return 0
	case SARIFRuleVerificationUnknown:
		return 1
	case SARIFRuleClientHelloSizeIssue:
		return 2
	case SARIFRuleTLS13NotSupported:
		return 3
	default:
		return 4
	}
}

func compareSARIFResults(a, b sarifResult) int {
	locA := firstLogicalLocation(a)
	locB := firstLogicalLocation(b)
	return cmp.Or(
		cmp.Compare(sarifRuleOrder(a.RuleID), sarifRuleOrder(b.RuleID)),
		cmp.Compare(a.RuleID, b.RuleID),
		cmp.Compare(locA, locB),
		cmp.Compare(a.Level, b.Level),
		cmp.Compare(a.Message.Text, b.Message.Text),
		cmp.Compare(a.PartialFingerprints["primaryLocationLineHash"], b.PartialFingerprints["primaryLocationLineHash"]),
	)
}

func firstLogicalLocation(r sarifResult) string {
	if len(r.Locations) > 0 && len(r.Locations[0].LogicalLocations) > 0 {
		return r.Locations[0].LogicalLocations[0].FullyQualifiedName
	}
	return ""
}

func buildSARIFLocations(artifactURI, targetName string) []sarifLocation {
	return []sarifLocation{
		{
			PhysicalLocation: &sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: artifactURI},
				Region:           &sarifRegion{StartLine: 1},
			},
			LogicalLocations: []sarifLogicalLocation{
				{
					Name:               targetName,
					FullyQualifiedName: targetName,
					Kind:               "endpoint",
				},
			},
		},
	}
}

func normalizeSARIFArtifactURI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "-" {
		return "targets.yaml"
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	if filepath.IsAbs(trimmed) || strings.HasPrefix(slashed, "/") || strings.HasPrefix(slashed, "../") || slashed == ".." {
		base := path.Base(slashed)
		if base == "" || base == "." || base == "/" {
			return "targets.yaml"
		}
		return base
	}
	cleaned := path.Clean(slashed)
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "" || cleaned == "." || cleaned == "/" || strings.HasPrefix(cleaned, "../") {
		return "targets.yaml"
	}
	return cleaned
}

func findingTargetDisplayName(f model.Finding, o model.Observation, hasObs bool) string {
	if hasObs {
		return o.Target.DisplayName()
	}
	if f.ObservationID != "" {
		return f.ObservationID
	}
	return "unknown-target"
}

func formatSARIFPolicyMessage(f model.Finding, targetName string) string {
	reason := cleanSingleLine(f.Reason)
	prefix := ""
	if f.PolicyID != "" && f.RuleID != "" {
		prefix = fmt.Sprintf("[%s/%s] ", f.PolicyID, f.RuleID)
	} else if f.RuleID != "" {
		prefix = fmt.Sprintf("[%s] ", f.RuleID)
	}
	if reason != "" {
		return prefix + reason
	}
	return fmt.Sprintf("%sPolicy evaluation for %s returned status %s.", prefix, targetName, f.Status)
}

func attachObservationProps(props map[string]any, o model.Observation) {
	if o.ProbeMode != "" {
		props["probeMode"] = string(o.ProbeMode)
	}
	if o.Outcome != "" {
		props["outcome"] = string(o.Outcome)
	}
	if o.NegotiatedGroup != nil && o.NegotiatedGroup.Name != "" {
		props["negotiatedGroup"] = formatGroup(o.NegotiatedGroup)
	}
	if o.Target.Namespace != "" {
		props["namespace"] = o.Target.Namespace
	}
	if o.Target.Service != "" {
		props["service"] = o.Target.Service
	}
}

func sarifFingerprint(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{'|'})
		}
		_, _ = h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func cleanSingleLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func computeSummaryCounts(obs []model.Observation, findings []model.Finding) summaryCounts {
	counts := summaryCounts{
		Observations: len(obs),
	}

	// Count one primary observation per unique target (preferring pq-offered, which reflects
	// what a PQ-capable client observes; fall back to the first sorted observation if absent).
	primaryByTarget := make(map[string]model.Observation)
	for _, o := range obs {
		key := o.Target.CanonicalKey()
		cur, exists := primaryByTarget[key]
		if !exists || (cur.ProbeMode != model.ProbeModePQOffered && o.ProbeMode == model.ProbeModePQOffered) {
			primaryByTarget[key] = o
		}
	}

	counts.Endpoints = len(primaryByTarget)
	for _, o := range primaryByTarget {
		switch o.Outcome {
		case model.OutcomeNegotiatedHybrid:
			counts.NegotiatedHybrid++
		case model.OutcomeNegotiatedClassical:
			counts.NegotiatedClassical++
		case model.OutcomeHandshakeFailed:
			counts.HandshakeFailed++
		case model.OutcomeUnreachable:
			counts.Unreachable++
		default:
			counts.Unknown++
		}
	}

	for _, f := range findings {
		switch f.Status {
		case model.StatusPass:
			counts.PolicyPass++
		case model.StatusFail:
			counts.PolicyFail++
		case model.StatusWaived:
			counts.PolicyWaived++
		case model.StatusUnknown:
			counts.PolicyUnknown++
		}
	}

	return counts
}
