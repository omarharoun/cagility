// SPDX-License-Identifier: Apache-2.0

package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// ProbeMode identifies the client key-exchange offer profile used for a probe.
type ProbeMode string

// Supported probe modes defined by the cagility v0.1 specification.
const (
	ProbeModePQOffered     ProbeMode = "pq-offered"
	ProbeModePQOnly        ProbeMode = "pq-only"
	ProbeModeClassicalOnly ProbeMode = "classical-only"
)

// AllProbeModes returns the three standard probe modes in canonical execution and report order.
func AllProbeModes() []ProbeMode {
	return []ProbeMode{
		ProbeModePQOffered,
		ProbeModePQOnly,
		ProbeModeClassicalOnly,
	}
}

// ModeOrder returns the canonical sort rank for a probe mode.
func ModeOrder(mode ProbeMode) int {
	switch mode {
	case ProbeModePQOffered:
		return 0
	case ProbeModePQOnly:
		return 1
	case ProbeModeClassicalOnly:
		return 2
	default:
		return 3
	}
}

// Outcome classifies the result of a single TLS probe.
type Outcome string

// Supported observation outcomes defined by the cagility v0.1 specification.
const (
	OutcomeNegotiatedHybrid    Outcome = "negotiated-hybrid"
	OutcomeNegotiatedClassical Outcome = "negotiated-classical"
	OutcomeHandshakeFailed     Outcome = "handshake-failed"
	OutcomeUnreachable         Outcome = "unreachable"
	OutcomeUnknown             Outcome = "unknown"
)

// Observation diagnostic flags defined by the cagility v0.1 specification.
const (
	FlagPossibleClientHelloSizeIssue = "possible-clienthello-size-issue"
	FlagTLS13NotSupported            = "tls13-not-supported"
)

// NegotiatedGroup records the TLS key-exchange group selected by the server.
type NegotiatedGroup struct {
	Name      string `json:"name"`
	Codepoint string `json:"codepoint"`
}

// Observation records one probe result against one target.
type Observation struct {
	ID              string           `json:"id"`
	Target          Target           `json:"target"`
	ProbeMode       ProbeMode        `json:"probeMode"`
	TLSVersion      string           `json:"tlsVersion,omitempty"`
	NegotiatedGroup *NegotiatedGroup `json:"negotiatedGroup,omitempty"`
	CipherSuite     string           `json:"cipherSuite,omitempty"`
	CertAlgorithm   string           `json:"certAlgorithm,omitempty"`
	Outcome         Outcome          `json:"outcome"`
	Flags           []string         `json:"flags,omitempty"`
	ObservedAt      time.Time        `json:"observedAt"`
	ProbeVersion    string           `json:"probeVersion"`
	Error           string           `json:"error,omitempty"`
}

// DefaultIDBucket is the default time bucket used when computing stable observation IDs.
const DefaultIDBucket = 5 * time.Minute

// ComputeObservationID returns a stable hash of the target, probe mode, and UTC time bucket.
func ComputeObservationID(target Target, mode ProbeMode, observedAt time.Time, bucket time.Duration) string {
	if bucket <= 0 {
		bucket = DefaultIDBucket
	}
	bucketed := observedAt.UTC().Truncate(bucket).Format(time.RFC3339)
	raw := fmt.Sprintf("%s|%s|%s", target.CanonicalKey(), mode, bucketed)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}
