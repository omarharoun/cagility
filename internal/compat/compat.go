// SPDX-License-Identifier: Apache-2.0

// Package compat provides the embedded compatibility registry for TLS key-exchange groups
// across supported runtime, proxy, service-mesh, and cryptographic library components.
package compat

import (
	_ "embed"
	"fmt"
	"strings"
	"sync"

	"sigs.k8s.io/yaml"
)

//go:embed compat.yaml
var embeddedCompatYAML []byte

// Status classifies whether a component version is known to support a TLS key-exchange group.
type Status string

// Compatibility statuses returned by Registry.Check.
const (
	StatusSupported   Status = "supported"
	StatusUnsupported Status = "unsupported"
	StatusUnknown     Status = "unknown"
)

// CheckResult records the compatibility evaluation for a component version and key-exchange group.
type CheckResult struct {
	Component  string `json:"component"`
	Version    string `json:"version"`
	Group      string `json:"group"`
	Constraint string `json:"constraint,omitempty"`
	Status     Status `json:"status"`
	Reason     string `json:"reason"`
}

type compatFile struct {
	Components map[string]componentEntry `json:"components"`
}

type componentEntry struct {
	Groups map[string]string `json:"groups"`
}

type groupConstraint struct {
	canonicalGroup string
	constraint     constraint
}

// Registry holds an immutable compatibility matrix loaded from compat.yaml.
type Registry struct {
	components map[string]map[string]groupConstraint
}

// Load parses and validates a compatibility YAML document.
func Load(data []byte) (*Registry, error) {
	var file compatFile
	if err := yaml.UnmarshalStrict(data, &file); err != nil {
		return nil, fmt.Errorf("parse compat registry: %w", err)
	}
	if len(file.Components) == 0 {
		return nil, fmt.Errorf("compat registry contains no components")
	}

	reg := &Registry{
		components: make(map[string]map[string]groupConstraint, len(file.Components)),
	}

	for compName, entry := range file.Components {
		compKey := strings.ToLower(strings.TrimSpace(compName))
		if compKey == "" {
			return nil, fmt.Errorf("compat registry contains empty component name")
		}
		if _, exists := reg.components[compKey]; exists {
			return nil, fmt.Errorf("duplicate component %q in compat registry", compName)
		}
		if len(entry.Groups) == 0 {
			return nil, fmt.Errorf("component %q has no group constraints", compName)
		}

		groupMap := make(map[string]groupConstraint, len(entry.Groups))
		for groupName, rawConstraint := range entry.Groups {
			trimmedGroup := strings.TrimSpace(groupName)
			if trimmedGroup == "" {
				return nil, fmt.Errorf("component %q contains empty group name", compName)
			}
			groupKey := strings.ToLower(trimmedGroup)
			if _, exists := groupMap[groupKey]; exists {
				return nil, fmt.Errorf("component %q contains duplicate group %q", compName, groupName)
			}
			parsed, err := parseConstraint(rawConstraint)
			if err != nil {
				return nil, fmt.Errorf("component %q group %q: %w", compName, groupName, err)
			}
			groupMap[groupKey] = groupConstraint{
				canonicalGroup: trimmedGroup,
				constraint:     parsed,
			}
		}
		reg.components[compKey] = groupMap
	}

	return reg, nil
}

var (
	defaultOnce     sync.Once
	defaultRegistry *Registry
	defaultErr      error
)

// Default returns the embedded immutable compatibility registry.
func Default() (*Registry, error) {
	defaultOnce.Do(func() {
		defaultRegistry, defaultErr = Load(embeddedCompatYAML)
	})
	return defaultRegistry, defaultErr
}

// Check evaluates whether component at version is compatible with the named TLS key-exchange group
// using the embedded default compatibility registry.
func Check(component, version, group string) (CheckResult, error) {
	reg, err := Default()
	if err != nil {
		return CheckResult{
			Component: strings.TrimSpace(component),
			Version:   strings.TrimSpace(version),
			Group:     strings.TrimSpace(group),
			Status:    StatusUnknown,
			Reason:    fmt.Sprintf("failed to load default compatibility registry: %v", err),
		}, err
	}
	return reg.Check(component, version, group)
}

// Check evaluates whether component at version is compatible with the named TLS key-exchange group.
// Unrecognized components, groups, or versions return StatusUnknown so callers fail closed unless
// explicitly overridden.
func (r *Registry) Check(component, version, group string) (CheckResult, error) {
	compTrim := strings.TrimSpace(component)
	verTrim := strings.TrimSpace(version)
	groupTrim := strings.TrimSpace(group)

	if r == nil {
		return CheckResult{
			Component: compTrim,
			Version:   verTrim,
			Group:     groupTrim,
			Status:    StatusUnknown,
			Reason:    "compatibility registry is nil",
		}, fmt.Errorf("compatibility registry is nil")
	}

	compKey := strings.ToLower(compTrim)
	groupsMap, compKnown := r.components[compKey]
	if !compKnown {
		return CheckResult{
			Component: compKey,
			Version:   verTrim,
			Group:     groupTrim,
			Status:    StatusUnknown,
			Reason:    fmt.Sprintf("unknown component %q", compTrim),
		}, nil
	}

	groupKey := strings.ToLower(groupTrim)
	gc, groupKnown := groupsMap[groupKey]
	if !groupKnown {
		return CheckResult{
			Component: compKey,
			Version:   verTrim,
			Group:     groupTrim,
			Status:    StatusUnknown,
			Reason:    fmt.Sprintf("unknown key-exchange group %q for component %s", groupTrim, compKey),
		}, nil
	}

	parsedVer, err := ParseVersion(verTrim)
	if err != nil {
		return CheckResult{
			Component:  compKey,
			Version:    verTrim,
			Group:      gc.canonicalGroup,
			Constraint: gc.constraint.raw,
			Status:     StatusUnknown,
			Reason:     fmt.Sprintf("unrecognized version %q for component %s", verTrim, compKey),
		}, nil
	}

	if gc.constraint.matches(parsedVer) {
		return CheckResult{
			Component:  compKey,
			Version:    verTrim,
			Group:      gc.canonicalGroup,
			Constraint: gc.constraint.raw,
			Status:     StatusSupported,
			Reason:     fmt.Sprintf("%s %s satisfies %s for %s", compKey, parsedVer.String(), gc.constraint.raw, gc.canonicalGroup),
		}, nil
	}

	return CheckResult{
		Component:  compKey,
		Version:    verTrim,
		Group:      gc.canonicalGroup,
		Constraint: gc.constraint.raw,
		Status:     StatusUnsupported,
		Reason:     fmt.Sprintf("%s %s does not satisfy %s for %s", compKey, parsedVer.String(), gc.constraint.raw, gc.canonicalGroup),
	}, nil
}
