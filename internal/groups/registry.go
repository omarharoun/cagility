// SPDX-License-Identifier: Apache-2.0

// Package groups provides the data-driven TLS key-exchange group registry loaded from groups.yaml.
package groups

import (
	_ "embed"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"sigs.k8s.io/yaml"
)

//go:embed groups.yaml
var embeddedGroupsYAML []byte

// Group describes a TLS key-exchange named group from the IANA registry.
type Group struct {
	Name                     string   `json:"name"`
	Codepoint                uint16   `json:"codepoint"`
	Hex                      string   `json:"hex"`
	Hybrid                   bool     `json:"hybrid"`
	Components               []string `json:"components"`
	NISTQuantumSecurityLevel int      `json:"nistQuantumSecurityLevel,omitempty"`
}

type registryFile struct {
	Groups []Group `json:"groups"`
}

// Registry holds an immutable lookup table of known TLS key-exchange groups.
type Registry struct {
	ordered     []Group
	byCodepoint map[uint16]Group
	byName      map[string]Group
}

// Load parses a groups YAML document and validates that codepoints and names are unique and consistent.
func Load(data []byte) (*Registry, error) {
	var file registryFile
	if err := yaml.UnmarshalStrict(data, &file); err != nil {
		return nil, fmt.Errorf("parse groups registry: %w", err)
	}
	if len(file.Groups) == 0 {
		return nil, fmt.Errorf("groups registry contains no groups")
	}

	reg := &Registry{
		ordered:     make([]Group, 0, len(file.Groups)),
		byCodepoint: make(map[uint16]Group, len(file.Groups)),
		byName:      make(map[string]Group, len(file.Groups)),
	}

	for _, g := range file.Groups {
		if strings.TrimSpace(g.Name) == "" {
			return nil, fmt.Errorf("group entry with codepoint %d has empty name", g.Codepoint)
		}
		if _, exists := reg.byCodepoint[g.Codepoint]; exists {
			return nil, fmt.Errorf("duplicate group codepoint %d (%s)", g.Codepoint, g.Name)
		}
		nameKey := strings.ToLower(g.Name)
		if _, exists := reg.byName[nameKey]; exists {
			return nil, fmt.Errorf("duplicate group name %q", g.Name)
		}

		expectedHex := FormatHex(g.Codepoint)
		parsedHex, err := parseHexCodepoint(g.Hex)
		if err != nil {
			return nil, fmt.Errorf("invalid hex codepoint %q for group %s: %w", g.Hex, g.Name, err)
		}
		if parsedHex != g.Codepoint {
			return nil, fmt.Errorf("group %s hex %q does not match decimal codepoint %d (expected %s)", g.Name, g.Hex, g.Codepoint, expectedHex)
		}
		g.Hex = expectedHex
		g.Components = slices.Clone(g.Components)

		reg.ordered = append(reg.ordered, g)
		reg.byCodepoint[g.Codepoint] = g
		reg.byName[nameKey] = g
	}

	return reg, nil
}

// Default returns the embedded immutable group registry.
func Default() (*Registry, error) {
	defaultOnce.Do(func() {
		defaultRegistry, defaultErr = Load(embeddedGroupsYAML)
	})
	return defaultRegistry, defaultErr
}

var (
	defaultOnce     sync.Once
	defaultRegistry *Registry
	defaultErr      error
)

// FormatHex formats a 16-bit TLS NamedGroup codepoint in canonical 0xNNNN uppercase form.
func FormatHex(codepoint uint16) string {
	return fmt.Sprintf("0x%04X", codepoint)
}

// UnknownGroup constructs the fallback descriptor for an unrecognized codepoint.
func UnknownGroup(codepoint uint16) Group {
	hexStr := FormatHex(codepoint)
	return Group{
		Name:      fmt.Sprintf("unknown-%s", hexStr),
		Codepoint: codepoint,
		Hex:       hexStr,
		Hybrid:    false,
	}
}

// Lookup looks up a group by its IANA uint16 codepoint.
// If the codepoint is unknown, it returns UnknownGroup(codepoint) and false.
func (r *Registry) Lookup(codepoint uint16) (Group, bool) {
	if g, ok := r.byCodepoint[codepoint]; ok {
		g.Components = slices.Clone(g.Components)
		return g, true
	}
	return UnknownGroup(codepoint), false
}

// LookupByName looks up a group by name (case-insensitive) or hex codepoint (e.g. "0x11EC").
func (r *Registry) LookupByName(name string) (Group, bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return Group{}, false
	}
	if g, ok := r.byName[strings.ToLower(trimmed)]; ok {
		g.Components = slices.Clone(g.Components)
		return g, true
	}
	if cp, err := parseHexCodepoint(trimmed); err == nil {
		return r.Lookup(cp)
	}
	return Group{}, false
}

// All returns a defensive copy of all registered groups in definition order.
func (r *Registry) All() []Group {
	out := make([]Group, len(r.ordered))
	for i, g := range r.ordered {
		g.Components = slices.Clone(g.Components)
		out[i] = g
	}
	return out
}

// Lookup looks up a codepoint in the embedded default registry.
func Lookup(codepoint uint16) (Group, bool) {
	reg, err := Default()
	if err != nil {
		return UnknownGroup(codepoint), false
	}
	return reg.Lookup(codepoint)
}

// LookupByName looks up a group name or hex codepoint in the embedded default registry.
func LookupByName(name string) (Group, bool) {
	reg, err := Default()
	if err != nil {
		return Group{}, false
	}
	return reg.LookupByName(name)
}

// All returns all groups from the embedded default registry.
func All() []Group {
	reg, err := Default()
	if err != nil {
		return nil
	}
	return reg.All()
}

func parseHexCodepoint(raw string) (uint16, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "0x") && !strings.HasPrefix(trimmed, "0X") {
		return 0, fmt.Errorf("missing 0x prefix")
	}
	val, err := strconv.ParseUint(trimmed[2:], 16, 16)
	if err != nil {
		return 0, err
	}
	return uint16(val), nil
}
