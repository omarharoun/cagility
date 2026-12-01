// SPDX-License-Identifier: Apache-2.0

// Package discover loads TLS probe targets from YAML inventory files and read-only Kubernetes APIs.
package discover

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/omarharoun/cagility/internal/model"
)

// FieldError describes a single validation failure at a 1-based YAML line number.
type FieldError struct {
	Line    int
	Field   string
	Message string
}

// ValidationError aggregates all validation failures discovered in a targets file.
type ValidationError struct {
	Errors []FieldError
}

// Error implements the error interface, listing every validation failure with its line number.
func (e *ValidationError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "target validation failed (%d error(s)):", len(e.Errors))
	for _, fe := range e.Errors {
		fmt.Fprintf(&b, "\n  line %d: %s", fe.Line, fe.Message)
	}
	return b.String()
}

// FromFile reads and validates a YAML targets inventory from path.
func FromFile(path string) ([]model.Target, error) {
	cleaned := filepath.Clean(path)
	// #nosec G304 -- path is an explicit user-supplied target inventory file path.
	data, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, fmt.Errorf("read targets file %s: %w", cleaned, err)
	}
	targets, err := ParseTargets(data)
	if err != nil {
		return nil, fmt.Errorf("validate targets file %s: %w", cleaned, err)
	}
	return targets, nil
}

// ParseTargets parses and validates a YAML list of target definitions from raw bytes,
// reporting all validation errors with their 1-based line numbers.
func ParseTargets(data []byte) ([]model.Target, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))

	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, &ValidationError{
				Errors: []FieldError{{
					Line:    1,
					Message: "empty YAML document; expected a list of targets",
				}},
			}
		}
		return nil, fmt.Errorf("parse YAML: %w", err)
	}

	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("parse YAML: %w", err)
		}
		line := extra.Line
		if line <= 0 {
			line = 1
		}
		return nil, &ValidationError{
			Errors: []FieldError{{
				Line:    line,
				Message: "multiple YAML documents are not supported",
			}},
		}
	}

	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, &ValidationError{
			Errors: []FieldError{{
				Line:    1,
				Message: "empty YAML document; expected a list of targets",
			}},
		}
	}

	root := resolveAlias(doc.Content[0])
	if root.Kind != yaml.SequenceNode {
		line := root.Line
		if line <= 0 {
			line = 1
		}
		return nil, &ValidationError{
			Errors: []FieldError{{
				Line:    line,
				Message: "expected a YAML list of targets",
			}},
		}
	}

	var (
		targets []model.Target
		errs    []FieldError
	)

	for _, elem := range root.Content {
		target, elemErrs := parseTargetNode(resolveAlias(elem))
		if len(elemErrs) > 0 {
			errs = append(errs, elemErrs...)
			continue
		}
		targets = append(targets, target)
	}

	if len(errs) > 0 {
		return nil, &ValidationError{Errors: errs}
	}

	if targets == nil {
		targets = []model.Target{}
	}
	return targets, nil
}

// FilterByNamespaces returns targets whose Namespace matches any entry in namespaces.
// If namespaces contains no non-empty entries, all targets are returned.
func FilterByNamespaces(targets []model.Target, namespaces []string) []model.Target {
	allowed := make(map[string]struct{}, len(namespaces))
	for _, ns := range namespaces {
		trimmed := strings.TrimSpace(ns)
		if trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}

	out := make([]model.Target, 0, len(targets))
	for _, t := range targets {
		if len(allowed) > 0 {
			if _, ok := allowed[t.Namespace]; !ok {
				continue
			}
		}
		out = append(out, cloneTarget(t))
	}
	return out
}

func cloneTarget(t model.Target) model.Target {
	if t.Labels != nil {
		t.Labels = maps.Clone(t.Labels)
	}
	return t
}

func parseTargetNode(node *yaml.Node) (model.Target, []FieldError) {
	if node == nil || node.Kind != yaml.MappingNode {
		line := 1
		if node != nil && node.Line > 0 {
			line = node.Line
		}
		return model.Target{}, []FieldError{{
			Line:    line,
			Message: "target entry must be a YAML mapping",
		}}
	}

	var (
		target  model.Target
		errs    []FieldError
		seen    = make(map[string]int, len(node.Content)/2)
		hasHost bool
		hasPort bool
	)

	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode := resolveAlias(node.Content[i])
		valNode := resolveAlias(node.Content[i+1])

		if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
			errs = append(errs, FieldError{
				Line:    keyNode.Line,
				Message: "target field name must be a string",
			})
			continue
		}

		field := keyNode.Value
		if prevLine, dup := seen[field]; dup {
			errs = append(errs, FieldError{
				Line:    keyNode.Line,
				Field:   field,
				Message: fmt.Sprintf("duplicate field %q (first defined on line %d)", field, prevLine),
			})
			continue
		}
		seen[field] = keyNode.Line

		switch field {
		case "host":
			hasHost = true
			host, ok := parseRequiredString(valNode, "host", &errs)
			if ok {
				target.Host = host
			}
		case "port":
			hasPort = true
			port, ok := parsePort(valNode, &errs)
			if ok {
				target.Port = port
			}
		case "sni":
			sni, ok := parseOptionalString(valNode, "sni", &errs)
			if ok {
				target.SNI = sni
			}
		case "namespace":
			ns, ok := parseOptionalString(valNode, "namespace", &errs)
			if ok {
				target.Namespace = ns
			}
		case "service":
			svc, ok := parseOptionalString(valNode, "service", &errs)
			if ok {
				target.Service = svc
			}
		case "labels":
			labels, ok := parseLabels(valNode, &errs)
			if ok {
				target.Labels = labels
			}
		default:
			errs = append(errs, FieldError{
				Line:    keyNode.Line,
				Field:   field,
				Message: fmt.Sprintf("unknown field %q", field),
			})
		}
	}

	if !hasHost {
		errs = append(errs, FieldError{
			Line:    node.Line,
			Field:   "host",
			Message: `missing required field "host"`,
		})
	}
	if !hasPort {
		errs = append(errs, FieldError{
			Line:    node.Line,
			Field:   "port",
			Message: `missing required field "port"`,
		})
	}

	return target, errs
}

func parseRequiredString(valNode *yaml.Node, field string, errs *[]FieldError) (string, bool) {
	if valNode.Kind != yaml.ScalarNode {
		*errs = append(*errs, FieldError{
			Line:    valNode.Line,
			Field:   field,
			Message: fmt.Sprintf("field %q must be a string, got non-scalar %s", field, describeKind(valNode.Kind)),
		})
		return "", false
	}
	if valNode.Tag != "!!str" {
		*errs = append(*errs, FieldError{
			Line:    valNode.Line,
			Field:   field,
			Message: fmt.Sprintf("field %q must be a non-empty string, got %s", field, describeScalarTag(valNode)),
		})
		return "", false
	}
	trimmed := strings.TrimSpace(valNode.Value)
	if trimmed == "" {
		*errs = append(*errs, FieldError{
			Line:    valNode.Line,
			Field:   field,
			Message: fmt.Sprintf("field %q must not be empty", field),
		})
		return "", false
	}
	return trimmed, true
}

func parseOptionalString(valNode *yaml.Node, field string, errs *[]FieldError) (string, bool) {
	if valNode.Kind == yaml.ScalarNode && valNode.Tag == "!!null" {
		return "", true
	}
	if valNode.Kind != yaml.ScalarNode {
		*errs = append(*errs, FieldError{
			Line:    valNode.Line,
			Field:   field,
			Message: fmt.Sprintf("field %q must be a string, got non-scalar %s", field, describeKind(valNode.Kind)),
		})
		return "", false
	}
	if valNode.Tag != "!!str" {
		*errs = append(*errs, FieldError{
			Line:    valNode.Line,
			Field:   field,
			Message: fmt.Sprintf("field %q must be a string, got %s", field, describeScalarTag(valNode)),
		})
		return "", false
	}
	return strings.TrimSpace(valNode.Value), true
}

func parsePort(valNode *yaml.Node, errs *[]FieldError) (int, bool) {
	if valNode.Kind != yaml.ScalarNode {
		*errs = append(*errs, FieldError{
			Line:    valNode.Line,
			Field:   "port",
			Message: fmt.Sprintf(`field "port" must be an integer between 1 and 65535, got non-scalar %s`, describeKind(valNode.Kind)),
		})
		return 0, false
	}
	if valNode.Tag != "!!int" {
		*errs = append(*errs, FieldError{
			Line:    valNode.Line,
			Field:   "port",
			Message: fmt.Sprintf(`field "port" must be an integer between 1 and 65535, got %s`, describeScalarTag(valNode)),
		})
		return 0, false
	}
	var port int
	if err := valNode.Decode(&port); err != nil {
		*errs = append(*errs, FieldError{
			Line:    valNode.Line,
			Field:   "port",
			Message: fmt.Sprintf(`field "port" must be a valid integer (%q): %v`, valNode.Value, err),
		})
		return 0, false
	}
	if port <= 0 || port > 65535 {
		*errs = append(*errs, FieldError{
			Line:    valNode.Line,
			Field:   "port",
			Message: fmt.Sprintf(`field "port" must be between 1 and 65535 (got %d)`, port),
		})
		return 0, false
	}
	return port, true
}

func parseLabels(valNode *yaml.Node, errs *[]FieldError) (map[string]string, bool) {
	if valNode.Kind == yaml.ScalarNode && valNode.Tag == "!!null" {
		return nil, true
	}
	if valNode.Kind != yaml.MappingNode {
		*errs = append(*errs, FieldError{
			Line:    valNode.Line,
			Field:   "labels",
			Message: fmt.Sprintf(`field "labels" must be a mapping of string keys to string values, got %s`, describeKind(valNode.Kind)),
		})
		return nil, false
	}

	labels := make(map[string]string, len(valNode.Content)/2)
	seen := make(map[string]int, len(valNode.Content)/2)
	ok := true

	for i := 0; i+1 < len(valNode.Content); i += 2 {
		lk := resolveAlias(valNode.Content[i])
		lv := resolveAlias(valNode.Content[i+1])

		if lk.Kind != yaml.ScalarNode || lk.Tag != "!!str" || strings.TrimSpace(lk.Value) == "" {
			*errs = append(*errs, FieldError{
				Line:    lk.Line,
				Field:   "labels",
				Message: "label key must be a non-empty string",
			})
			ok = false
			continue
		}
		key := lk.Value
		if prevLine, dup := seen[key]; dup {
			*errs = append(*errs, FieldError{
				Line:    lk.Line,
				Field:   "labels." + key,
				Message: fmt.Sprintf("duplicate label key %q (first defined on line %d)", key, prevLine),
			})
			ok = false
			continue
		}
		seen[key] = lk.Line

		if lv.Kind != yaml.ScalarNode || lv.Tag != "!!str" {
			*errs = append(*errs, FieldError{
				Line:    lv.Line,
				Field:   "labels." + key,
				Message: fmt.Sprintf("label %q value must be a string", key),
			})
			ok = false
			continue
		}
		labels[key] = lv.Value
	}

	if !ok || len(labels) == 0 {
		return nil, ok
	}
	return labels, true
}

func resolveAlias(node *yaml.Node) *yaml.Node {
	for depth := 0; node != nil && node.Kind == yaml.AliasNode && node.Alias != nil && depth < 16; depth++ {
		node = node.Alias
	}
	return node
}

func describeKind(kind yaml.Kind) string {
	switch kind {
	case yaml.SequenceNode:
		return "sequence"
	case yaml.MappingNode:
		return "mapping"
	case yaml.ScalarNode:
		return "scalar"
	default:
		return "node"
	}
}

func describeScalarTag(node *yaml.Node) string {
	switch node.Tag {
	case "!!null":
		return "null"
	case "!!bool":
		return "boolean"
	case "!!int":
		return "integer"
	case "!!float":
		return "float"
	case "!!str":
		return "string"
	default:
		return node.Tag
	}
}
