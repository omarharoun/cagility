// SPDX-License-Identifier: Apache-2.0

// Package adapter defines the shared contract, data types, authorization guards,
// diff helper, and registry implemented by all cagility enforcement adapters.
package adapter

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// ApplyMode controls whether an adapter emits a reviewable pull-request/patch artifact
// or mutates live target state directly.
type ApplyMode string

// Supported apply modes for adapter execution.
const (
	ModePR     ApplyMode = "pr"
	ModeDirect ApplyMode = "direct"
)

// EffectiveMode returns mode if non-empty, otherwise ModePR.
func EffectiveMode(mode ApplyMode) ApplyMode {
	if mode == "" {
		return ModePR
	}
	return mode
}

// ValidateApplyAuth enforces apply-mode authorization rules.
// An empty mode defaults to ModePR. ModeDirect is rejected unless allowDirect is true
// and a non-empty approver is supplied.
func ValidateApplyAuth(mode ApplyMode, approver string, allowDirect bool) error {
	effective := EffectiveMode(mode)
	switch effective {
	case ModePR:
		return nil
	case ModeDirect:
		if !allowDirect {
			return fmt.Errorf("direct apply mode requires explicit opt-in")
		}
		if strings.TrimSpace(approver) == "" {
			return fmt.Errorf("direct apply mode requires a non-empty approver")
		}
		return nil
	default:
		return fmt.Errorf("unsupported apply mode %q", mode)
	}
}

// Scope constrains which resources an adapter discovers.
type Scope struct {
	Namespaces  []string          `json:"namespaces,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Paths       []string          `json:"paths,omitempty"`
	KubeContext string            `json:"kubeContext,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// Asset represents a manageable TLS configuration surface discovered by an adapter.
type Asset struct {
	ID               string            `json:"id"`
	Adapter          string            `json:"adapter"`
	Kind             string            `json:"kind"`
	Target           string            `json:"target"`
	Namespace        string            `json:"namespace,omitempty"`
	Service          string            `json:"service,omitempty"`
	Labels           map[string]string `json:"labels,omitempty"`
	Exposure         string            `json:"exposure,omitempty"`
	Component        string            `json:"component,omitempty"`
	ComponentVersion string            `json:"componentVersion,omitempty"`
	CurrentGroups    []string          `json:"currentGroups,omitempty"`
	Location         string            `json:"location,omitempty"`
	Metadata         map[string]string `json:"metadata,omitempty"`
}

// Desired describes the target cryptographic group state requested for an Asset.
type Desired struct {
	Asset                Asset     `json:"asset"`
	Groups               []string  `json:"groups"`
	KeepFallback         bool      `json:"keepFallback"`
	Mode                 ApplyMode `json:"mode,omitempty"`
	Approver             string    `json:"approver,omitempty"`
	AllowUnknownVersions bool      `json:"allowUnknownVersions,omitempty"`
	OutputDir            string    `json:"outputDir,omitempty"`
}

// Change describes a single deterministic configuration or source-file transformation.
type Change struct {
	Path   string `json:"path"`
	Before string `json:"before"`
	After  string `json:"after"`
	Diff   string `json:"diff,omitempty"`
}

// Precheck describes a prerequisite verification step associated with a Plan.
type Precheck struct {
	Kind        string `json:"kind"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
}

// Plan represents a pure, reversible set of changes produced by an adapter.
type Plan struct {
	ID                   string            `json:"id"`
	Adapter              string            `json:"adapter"`
	AssetID              string            `json:"assetId"`
	Target               string            `json:"target"`
	Mode                 ApplyMode         `json:"mode"`
	Approver             string            `json:"approver,omitempty"`
	DesiredGroups        []string          `json:"desiredGroups"`
	Changes              []Change          `json:"changes,omitempty"`
	Diff                 string            `json:"diff,omitempty"`
	RiskLevel            string            `json:"riskLevel,omitempty"`
	Prechecks            []Precheck        `json:"prechecks,omitempty"`
	RollbackSummary      string            `json:"rollbackSummary,omitempty"`
	AllowUnknownVersions bool              `json:"allowUnknownVersions,omitempty"`
	Metadata             map[string]string `json:"metadata,omitempty"`
}

// Receipt records the result of applying a Plan, including exact prior state for rollback.
type Receipt struct {
	ID         string            `json:"id"`
	PlanID     string            `json:"planId"`
	Adapter    string            `json:"adapter"`
	AssetID    string            `json:"assetId"`
	Target     string            `json:"target"`
	Mode       ApplyMode         `json:"mode"`
	Approver   string            `json:"approver,omitempty"`
	AppliedAt  time.Time         `json:"appliedAt"`
	Changed    bool              `json:"changed"`
	PriorState map[string]string `json:"priorState,omitempty"`
	NewState   map[string]string `json:"newState,omitempty"`
	Artifacts  []string          `json:"artifacts,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

// Adapter reads and updates one tool's TLS key-exchange configuration.
// Plan must be pure (no writes), Apply must be idempotent, and Rollback must restore
// the prior state recorded in Receipt.
type Adapter interface {
	Name() string
	Discover(ctx context.Context, scope Scope) ([]Asset, error)
	Plan(ctx context.Context, desired Desired) (Plan, error) // pure, no writes
	Apply(ctx context.Context, plan Plan) (Receipt, error)   // idempotent
	Rollback(ctx context.Context, r Receipt) error           // restores prior state
}

// Registry stores compiled-in adapters indexed by unique name.
type Registry struct {
	mu       sync.RWMutex
	adapters map[string]Adapter
}

// NewRegistry constructs an empty adapter Registry.
func NewRegistry() *Registry {
	return &Registry{
		adapters: make(map[string]Adapter),
	}
}

// Register adds an adapter to the registry. It rejects nil adapters, empty names,
// and duplicate registrations.
func (r *Registry) Register(a Adapter) error {
	if r == nil {
		return fmt.Errorf("adapter registry is nil")
	}
	if a == nil {
		return fmt.Errorf("cannot register nil adapter")
	}
	name := strings.TrimSpace(a.Name())
	if name == "" {
		return fmt.Errorf("adapter name must not be empty")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.adapters[name]; exists {
		return fmt.Errorf("adapter %q is already registered", name)
	}
	r.adapters[name] = a
	return nil
}

// Get returns the registered adapter for name, or false if none is registered.
func (r *Registry) Get(name string) (Adapter, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.adapters[strings.TrimSpace(name)]
	return a, ok
}

// Names returns all registered adapter names in sorted order.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.adapters))
	for name := range r.adapters {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// List returns all registered adapters sorted by Name().
func (r *Registry) List() []Adapter {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.adapters))
	for name := range r.adapters {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]Adapter, 0, len(names))
	for _, name := range names {
		out = append(out, r.adapters[name])
	}
	return out
}
