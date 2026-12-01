// SPDX-License-Identifier: Apache-2.0

// Package planner turns failing TLS policy findings and discovered adapter assets into
// deterministic, wave-ordered rollout plans and executes them with prechecks, postchecks,
// and automatic rollback.
package planner

import (
	"context"
	"time"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/compat"
	"github.com/omarharoun/cagility/internal/model"
	"github.com/omarharoun/cagility/internal/policy"
)

const (
	// DefaultBatchSize is the default maximum number of steps per production rollout wave.
	DefaultBatchSize = 5

	// DataLifetimeLabel is the Kubernetes/target label key carrying data confidentiality lifetime.
	DataLifetimeLabel = "cagility.example/data-lifetime"

	// ExposureLabel is the optional label key specifying target exposure ("external" or "internal").
	ExposureLabel = "cagility.example/exposure"

	// EnvLabel is the label key used to identify environment tier (e.g. "prod", "staging", "dev").
	EnvLabel = "env"

	// PassingHybridNote is the fixed report wording for a postcheck confirming hybrid negotiation.
	PassingHybridNote = "server selects hybrid for PQ-capable clients"

	// DefaultHybridGroup is the primary PQ/T hybrid group requested by the planner.
	DefaultHybridGroup = "X25519MLKEM768"

	// DefaultFallbackGroup is the classical fallback group retained unless forbidden by policy.
	DefaultFallbackGroup = "X25519"
)

// Environment phase constants for rollout waves.
const (
	EnvNonProduction = "non-production"
	EnvProduction    = "production"
)

// Exposure classification constants for ranking.
const (
	ExposureExternal = "external"
	ExposureInternal = "internal"
)

// StepStatus describes the execution outcome of a single rollout step.
type StepStatus string

// Supported rollout step execution statuses.
const (
	StepSucceeded  StepStatus = "succeeded"
	StepFailed     StepStatus = "failed"
	StepRolledBack StepStatus = "rolled-back"
	StepSkipped    StepStatus = "skipped"
)

// Input holds all inputs required by BuildPlan to construct a deterministic RolloutPlan.
type Input struct {
	Findings             []model.Finding
	Observations         []model.Observation
	Assets               []adapter.Asset
	Policies             []policy.Policy
	Adapters             *adapter.Registry
	Compat               *compat.Registry
	BatchSize            int
	Mode                 adapter.ApplyMode
	Approver             string
	AllowUnknownVersions bool
	OutputDir            string
	Dependencies         map[string][]model.Target
	Now                  func() time.Time
}

// RolloutPlan represents an ordered, staged, and reversible plan across waves of adapter steps.
type RolloutPlan struct {
	ID        string            `json:"id"`
	CreatedAt time.Time         `json:"createdAt"`
	Mode      adapter.ApplyMode `json:"mode"`
	Approver  string            `json:"approver,omitempty"`
	BatchSize int               `json:"batchSize"`
	Waves     []Wave            `json:"waves"`
	Unmatched []UnmatchedTarget `json:"unmatched,omitempty"`
	Summary   string            `json:"summary"`
}

// Wave groups a set of rollout steps that execute together at the same rollout stage.
type Wave struct {
	Number      int    `json:"number"`
	Name        string `json:"name"`
	Environment string `json:"environment"`
	Steps       []Step `json:"steps"`
}

// Step represents a single planned configuration change for one discovered adapter asset.
type Step struct {
	ID                    string               `json:"id"`
	Wave                  int                  `json:"wave"`
	Order                 int                  `json:"order"`
	Adapter               string               `json:"adapter"`
	AssetID               string               `json:"assetId"`
	Component             string               `json:"component,omitempty"`
	ComponentVersion      string               `json:"componentVersion,omitempty"`
	Target                model.Target         `json:"target"`
	TargetAddress         string               `json:"targetAddress"`
	Exposure              string               `json:"exposure,omitempty"`
	DataLifetime          string               `json:"dataLifetime,omitempty"`
	DataLifetimeHours     float64              `json:"dataLifetimeHours"`
	FindingIDs            []string             `json:"findingIds,omitempty"`
	DesiredGroups         []string             `json:"desiredGroups"`
	KeepFallback          bool                 `json:"keepFallback"`
	Mode                  adapter.ApplyMode    `json:"mode"`
	Diff                  string               `json:"diff,omitempty"`
	RiskLevel             string               `json:"riskLevel,omitempty"`
	Prechecks             []adapter.Precheck   `json:"prechecks,omitempty"`
	CompatChecks          []compat.CheckResult `json:"compatChecks,omitempty"`
	RollbackSummary       string               `json:"rollbackSummary,omitempty"`
	DependencyTargets     []model.Target       `json:"dependencyTargets,omitempty"`
	PriorClassicalOutcome model.Outcome        `json:"priorClassicalOutcome,omitempty"`
	Plan                  adapter.Plan         `json:"plan"`
}

// UnmatchedTarget records a failing finding whose target did not match any discovered adapter asset.
type UnmatchedTarget struct {
	FindingID     string       `json:"findingId"`
	ObservationID string       `json:"observationId"`
	Target        model.Target `json:"target"`
	Reason        string       `json:"reason"`
}

// PQOnlyProbeFunc probes a dependency target using pq-only mode to verify hybrid support.
type PQOnlyProbeFunc func(ctx context.Context, target model.Target) (model.Observation, error)

// PostcheckProbeFunc probes a target after Apply using the requested probe mode.
type PostcheckProbeFunc func(ctx context.Context, target model.Target, mode model.ProbeMode) (model.Observation, error)

// PrecheckResult records the outcome of compatibility and dependency prechecks for a step.
type PrecheckResult struct {
	Passed           bool                 `json:"passed"`
	CompatChecks     []compat.CheckResult `json:"compatChecks,omitempty"`
	DependencyProbes []model.Observation  `json:"dependencyProbes,omitempty"`
	Error            string               `json:"error,omitempty"`
}

// PostcheckResult records the outcome of post-apply verification probes for a step.
type PostcheckResult struct {
	Executed  bool               `json:"executed"`
	Passed    bool               `json:"passed"`
	PQOffered *model.Observation `json:"pqOffered,omitempty"`
	Classical *model.Observation `json:"classical,omitempty"`
	Note      string             `json:"note,omitempty"`
	Error     string             `json:"error,omitempty"`
}

// StepResult records the execution, verification, and any automatic rollback for one Step.
type StepResult struct {
	StepID        string           `json:"stepId"`
	Wave          int              `json:"wave"`
	Order         int              `json:"order"`
	Adapter       string           `json:"adapter"`
	AssetID       string           `json:"assetId"`
	Target        string           `json:"target"`
	Status        StepStatus       `json:"status"`
	Precheck      PrecheckResult   `json:"precheck"`
	Receipt       *adapter.Receipt `json:"receipt,omitempty"`
	Postcheck     PostcheckResult  `json:"postcheck"`
	RolledBack    bool             `json:"rolledBack"`
	RollbackError string           `json:"rollbackError,omitempty"`
	Error         string           `json:"error,omitempty"`
}

// WaveResult aggregates the StepResult entries for one Wave.
type WaveResult struct {
	Number      int          `json:"number"`
	Name        string       `json:"name"`
	Environment string       `json:"environment"`
	Succeeded   bool         `json:"succeeded"`
	Steps       []StepResult `json:"steps"`
}

// ExecutionReport summarizes the full execution of a RolloutPlan.
type ExecutionReport struct {
	PlanID      string            `json:"planId"`
	Mode        adapter.ApplyMode `json:"mode"`
	StartedAt   time.Time         `json:"startedAt"`
	CompletedAt time.Time         `json:"completedAt"`
	Succeeded   bool              `json:"succeeded"`
	Waves       []WaveResult      `json:"waves"`
	Steps       []StepResult      `json:"steps"`
}
