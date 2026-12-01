// SPDX-License-Identifier: Apache-2.0

package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// FindingStatus represents the policy evaluation status for an observation against a rule.
type FindingStatus string

// Supported finding statuses defined by the cagility v0.1 specification.
const (
	StatusPass    FindingStatus = "pass"
	StatusFail    FindingStatus = "fail"
	StatusUnknown FindingStatus = "unknown"
	StatusWaived  FindingStatus = "waived"
)

// Finding joins an observation with a policy rule evaluation result.
type Finding struct {
	ID             string        `json:"id"`
	ObservationID  string        `json:"observationId"`
	PolicyID       string        `json:"policyId"`
	RuleID         string        `json:"ruleId"`
	Status         FindingStatus `json:"status"`
	Severity       string        `json:"severity"`
	Reason         string        `json:"reason"`
	RemediationRef string        `json:"remediationRef,omitempty"`
}

// ComputeFindingID returns a deterministic hash identifying a finding.
func ComputeFindingID(observationID, policyID, ruleID string) string {
	raw := fmt.Sprintf("%s|%s|%s", observationID, policyID, ruleID)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}
