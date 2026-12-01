// SPDX-License-Identifier: Apache-2.0

// Package policy loads, validates, and deterministically evaluates cagility TLS policies
// against primary pq-offered observations.
package policy

const (
	// APIVersionV1Alpha1 is the supported policy schema API version for v0.1.
	APIVersionV1Alpha1 = "cagility.example/v1alpha1"
	// KindPolicy is the expected Kubernetes-style resource kind for policy documents.
	KindPolicy = "Policy"

	// KeyExchangeHybrid requires endpoints to negotiate a hybrid post-quantum key-exchange group.
	KeyExchangeHybrid = "hybrid"
	// KeyExchangeClassicalAllowed permits classical key-exchange groups as well as hybrid groups.
	KeyExchangeClassicalAllowed = "classical-allowed"

	// ExpiryDateLayout is the required YYYY-MM-DD format for waiver expiration dates.
	ExpiryDateLayout = "2006-01-02"
)

// Policy defines TLS cryptographic requirements and waivers for matching targets.
type Policy struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Metadata   Metadata `json:"metadata"`
	Spec       Spec     `json:"spec"`
}

// Metadata identifies a policy resource.
type Metadata struct {
	Name string `json:"name"`
}

// Spec defines the target selector, evaluation rules, and waivers of a policy.
type Spec struct {
	Selector Selector `json:"selector,omitempty"`
	Rules    []Rule   `json:"rules"`
	Waivers  []Waiver `json:"waivers,omitempty"`
}

// Selector matches targets by namespace and labels.
// An empty Namespaces slice matches all namespaces; all Labels entries must match target labels.
type Selector struct {
	Namespaces []string          `json:"namespaces,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// Rule defines a single named requirement evaluated against matching observations.
type Rule struct {
	ID       string          `json:"id"`
	Require  RuleRequirement `json:"require"`
	Severity string          `json:"severity,omitempty"`
}

// RuleRequirement specifies one or more v0.1 cryptographic posture constraints.
type RuleRequirement struct {
	KeyExchange   string   `json:"keyExchange,omitempty"`
	TLSMinVersion string   `json:"tlsMinVersion,omitempty"`
	AllowedGroups []string `json:"allowedGroups,omitempty"`
	DeniedGroups  []string `json:"deniedGroups,omitempty"`
}

// Waiver temporarily converts a failing rule result for a target into waived until Expires (inclusive UTC date).
type Waiver struct {
	Rule    string `json:"rule"`
	Target  string `json:"target"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
}
