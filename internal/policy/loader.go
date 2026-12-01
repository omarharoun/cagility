// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	yamlv3 "gopkg.in/yaml.v3"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/omarharoun/cagility/internal/groups"
)

// LoadFile reads and validates one or more YAML policy documents from path.
func LoadFile(path string) ([]Policy, error) {
	data, err := os.ReadFile(path) //nolint:gosec // caller-supplied policy file path is intentional
	if err != nil {
		return nil, fmt.Errorf("read policy file %s: %w", path, err)
	}
	policies, err := Load(data)
	if err != nil {
		return nil, fmt.Errorf("load policy file %s: %w", path, err)
	}
	return policies, nil
}

// Load parses and validates a single-document or multi-document YAML byte slice into Policy values.
func Load(data []byte) ([]Policy, error) {
	dec := yamlv3.NewDecoder(bytes.NewReader(data))
	var policies []Policy

	for docIdx := 1; ; docIdx++ {
		var node yamlv3.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode policy YAML document %d: %w", docIdx, err)
		}
		if isEmptyYAMLNode(&node) {
			continue
		}

		docBytes, err := yamlv3.Marshal(&node)
		if err != nil {
			return nil, fmt.Errorf("marshal policy YAML document %d: %w", docIdx, err)
		}

		var p Policy
		if err := sigsyaml.UnmarshalStrict(docBytes, &p); err != nil {
			return nil, fmt.Errorf("parse policy document %d: %w", docIdx, err)
		}
		if err := Validate(p); err != nil {
			return nil, fmt.Errorf("validate policy document %d: %w", docIdx, err)
		}
		policies = append(policies, p)
	}

	if len(policies) == 0 {
		return nil, fmt.Errorf("no policy documents found")
	}
	if err := ValidateAll(policies); err != nil {
		return nil, err
	}
	return policies, nil
}

// ValidateAll checks every policy individually and verifies policy names are unique.
func ValidateAll(policies []Policy) error {
	seenNames := make(map[string]struct{}, len(policies))
	for i, p := range policies {
		if err := Validate(p); err != nil {
			return fmt.Errorf("policy %d (%q): %w", i, p.Metadata.Name, err)
		}
		if _, exists := seenNames[p.Metadata.Name]; exists {
			return fmt.Errorf("duplicate policy metadata.name %q", p.Metadata.Name)
		}
		seenNames[p.Metadata.Name] = struct{}{}
	}
	return nil
}

// Validate verifies required policy fields, rule definitions, group references, and waiver formats.
func Validate(p Policy) error {
	if strings.TrimSpace(p.APIVersion) == "" {
		return fmt.Errorf("apiVersion is required")
	}
	if p.APIVersion != APIVersionV1Alpha1 {
		return fmt.Errorf("unsupported apiVersion %q (expected %q)", p.APIVersion, APIVersionV1Alpha1)
	}
	if strings.TrimSpace(p.Kind) == "" {
		return fmt.Errorf("kind is required")
	}
	if p.Kind != KindPolicy {
		return fmt.Errorf("unsupported kind %q (expected %q)", p.Kind, KindPolicy)
	}
	if strings.TrimSpace(p.Metadata.Name) == "" {
		return fmt.Errorf("metadata.name is required")
	}

	if err := validateSelector(p.Spec.Selector); err != nil {
		return err
	}
	if len(p.Spec.Rules) == 0 {
		return fmt.Errorf("spec.rules must contain at least one rule")
	}

	seenRules := make(map[string]struct{}, len(p.Spec.Rules))
	for i, r := range p.Spec.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("spec.rules[%d].id is required", i)
		}
		if _, exists := seenRules[r.ID]; exists {
			return fmt.Errorf("duplicate rule id %q in policy %q", r.ID, p.Metadata.Name)
		}
		seenRules[r.ID] = struct{}{}

		if err := validateRuleRequirement(r.Require); err != nil {
			return fmt.Errorf("rule %q: %w", r.ID, err)
		}
	}

	for i, w := range p.Spec.Waivers {
		if err := validateWaiver(w); err != nil {
			return fmt.Errorf("spec.waivers[%d]: %w", i, err)
		}
	}

	return nil
}

func validateSelector(s Selector) error {
	for i, ns := range s.Namespaces {
		if strings.TrimSpace(ns) == "" {
			return fmt.Errorf("spec.selector.namespaces[%d] must not be empty", i)
		}
	}
	for k := range s.Labels {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("spec.selector.labels key must not be empty")
		}
	}
	return nil
}

func validateRuleRequirement(req RuleRequirement) error {
	hasRequirement := req.KeyExchange != "" ||
		req.TLSMinVersion != "" ||
		len(req.AllowedGroups) > 0 ||
		len(req.DeniedGroups) > 0
	if !hasRequirement {
		return fmt.Errorf("require must specify at least one rule condition")
	}

	if req.KeyExchange != "" {
		switch req.KeyExchange {
		case KeyExchangeHybrid, KeyExchangeClassicalAllowed:
		default:
			return fmt.Errorf("invalid keyExchange %q (expected %q or %q)",
				req.KeyExchange, KeyExchangeHybrid, KeyExchangeClassicalAllowed)
		}
	}

	if req.TLSMinVersion != "" {
		if _, err := parseTLSVersion(req.TLSMinVersion); err != nil {
			return fmt.Errorf("invalid tlsMinVersion %q: %w", req.TLSMinVersion, err)
		}
	}

	if req.AllowedGroups != nil && len(req.AllowedGroups) == 0 {
		return fmt.Errorf("allowedGroups must not be empty when specified")
	}
	if req.DeniedGroups != nil && len(req.DeniedGroups) == 0 {
		return fmt.Errorf("deniedGroups must not be empty when specified")
	}
	for _, entry := range req.AllowedGroups {
		if _, err := resolveGroupSpec(entry); err != nil {
			return fmt.Errorf("invalid allowedGroups entry %q: %w", entry, err)
		}
	}
	for _, entry := range req.DeniedGroups {
		if _, err := resolveGroupSpec(entry); err != nil {
			return fmt.Errorf("invalid deniedGroups entry %q: %w", entry, err)
		}
	}
	return nil
}

func validateWaiver(w Waiver) error {
	if strings.TrimSpace(w.Rule) == "" {
		return fmt.Errorf("rule is required")
	}
	if strings.TrimSpace(w.Target) == "" {
		return fmt.Errorf("target is required")
	}
	if strings.TrimSpace(w.Reason) == "" {
		return fmt.Errorf("reason is required")
	}
	if strings.TrimSpace(w.Expires) == "" {
		return fmt.Errorf("expires is required")
	}
	if _, err := parseExpiryDate(w.Expires); err != nil {
		return fmt.Errorf("invalid expires %q: %w", w.Expires, err)
	}
	return nil
}

func parseExpiryDate(raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != len(ExpiryDateLayout) {
		return time.Time{}, fmt.Errorf("expected YYYY-MM-DD format")
	}
	parsed, err := time.ParseInLocation(ExpiryDateLayout, trimmed, time.UTC)
	if err != nil {
		return time.Time{}, fmt.Errorf("expected YYYY-MM-DD format: %w", err)
	}
	return parsed, nil
}

func parseTLSVersion(raw string) (int, error) {
	switch strings.TrimSpace(raw) {
	case "1.0":
		return 0x0301, nil
	case "1.1":
		return 0x0302, nil
	case "1.2":
		return 0x0303, nil
	case "1.3":
		return 0x0304, nil
	default:
		return 0, fmt.Errorf("unsupported TLS version (expected 1.0, 1.1, 1.2, or 1.3)")
	}
}

func resolveGroupSpec(raw string) (groups.Group, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return groups.Group{}, fmt.Errorf("group specification must not be empty")
	}
	if g, ok := groups.LookupByName(trimmed); ok {
		return g, nil
	}
	if strings.HasPrefix(trimmed, "0x") || strings.HasPrefix(trimmed, "0X") {
		val, err := strconv.ParseUint(trimmed[2:], 16, 16)
		if err != nil {
			return groups.Group{}, fmt.Errorf("invalid hex group codepoint: %w", err)
		}
		g, _ := groups.Lookup(uint16(val))
		return g, nil
	}
	if isASCIIDigits(trimmed) {
		val, err := strconv.ParseUint(trimmed, 10, 16)
		if err != nil {
			return groups.Group{}, fmt.Errorf("invalid decimal group codepoint: %w", err)
		}
		g, _ := groups.Lookup(uint16(val))
		return g, nil
	}
	return groups.Group{}, fmt.Errorf("unknown TLS key-exchange group")
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isEmptyYAMLNode(node *yamlv3.Node) bool {
	if node == nil || node.Kind == 0 {
		return true
	}
	if node.Kind == yamlv3.DocumentNode {
		if len(node.Content) == 0 {
			return true
		}
		if len(node.Content) == 1 && node.Content[0].Kind == yamlv3.ScalarNode && node.Content[0].Tag == "!!null" {
			return true
		}
	}
	return false
}
