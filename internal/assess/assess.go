// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/omarharoun/cagility/internal/importer"
)

// FixedNote states the mandatory scope and phrasing for CBOM algorithm assessment outputs.
const FixedNote = "Note: server selects hybrid for PQ-capable clients; CBOM assessment classifies listed algorithms by standard and does not assert endpoint immunity."

// FailThreshold controls which classification statuses cause a non-zero exit code.
type FailThreshold string

// Supported fail thresholds for cagility assess.
const (
	FailDeprecated        FailThreshold = "deprecated"
	FailQuantumVulnerable FailThreshold = "quantum-vulnerable"
	FailNone              FailThreshold = "none"
)

// ParseFailThreshold validates and normalizes a fail-on flag value.
func ParseFailThreshold(raw string) (FailThreshold, error) {
	switch FailThreshold(strings.ToLower(strings.TrimSpace(raw))) {
	case "", FailDeprecated:
		return FailDeprecated, nil
	case FailQuantumVulnerable:
		return FailQuantumVulnerable, nil
	case FailNone:
		return FailNone, nil
	default:
		return "", fmt.Errorf("unsupported --fail-on %q: expected deprecated, quantum-vulnerable, or none", raw)
	}
}

// Location identifies a source or artifact occurrence attached to a CBOM asset.
type Location struct {
	File   string `json:"file"`
	Line   int    `json:"line,omitempty"`
	Symbol string `json:"symbol,omitempty"`
}

// AssetAssessment records the classification and traceability metadata for a single CBOM asset.
type AssetAssessment struct {
	BOMRef          string     `json:"bomRef"`
	Name            string     `json:"name"`
	AssetType       string     `json:"assetType"`
	Primitive       string     `json:"primitive,omitempty"`
	Family          string     `json:"family"`
	Status          Status     `json:"status"`
	Citation        string     `json:"citation"`
	MigrationTarget string     `json:"migrationTarget,omitempty"`
	Rationale       string     `json:"rationale"`
	Source          string     `json:"source"`
	ObservedOnWire  bool       `json:"observedOnWire"`
	Services        []string   `json:"services,omitempty"`
	Locations       []Location `json:"locations,omitempty"`
}

// Summary aggregates assessed asset counts by classification status.
type Summary struct {
	Total                  int `json:"total"`
	DeprecatedClassical    int `json:"deprecatedClassical"`
	QuantumVulnerable      int `json:"quantumVulnerable"`
	Unknown                int `json:"unknown"`
	ClassicalAdequate      int `json:"classicalAdequate"`
	PQHybridOrStandardized int `json:"pqHybridOrStandardized"`
}

// Report is the top-level output of a CBOM assessment run.
type Report struct {
	ToolVersion     string            `json:"toolVersion,omitempty"`
	CBOMSpecVersion string            `json:"cbomSpecVersion"`
	InputSource     string            `json:"inputSource,omitempty"`
	Summary         Summary           `json:"summary"`
	Assessments     []AssetAssessment `json:"assessments"`
	Note            string            `json:"note"`
}

// Option customizes CBOM assessment behavior.
type Option func(*assessConfig)

type assessConfig struct {
	registry    *Registry
	toolVersion string
	inputSource string
}

// WithRegistry overrides the algorithm classification registry used during assessment.
func WithRegistry(reg *Registry) Option {
	return func(c *assessConfig) {
		c.registry = reg
	}
}

// WithToolVersion sets the cagility tool version recorded in the assessment report.
func WithToolVersion(version string) Option {
	return func(c *assessConfig) {
		c.toolVersion = strings.TrimSpace(version)
	}
}

// WithInputSource records the logical input file path or label for reports and SARIF locations.
func WithInputSource(source string) Option {
	return func(c *assessConfig) {
		c.inputSource = strings.TrimSpace(source)
	}
}

// EvaluateJSON parses a CycloneDX 1.6 or 1.7 CBOM JSON document and assesses its cryptographic assets.
func EvaluateJSON(data []byte, opts ...Option) (*Report, error) {
	bom, err := importer.LoadCBOM(data)
	if err != nil {
		return nil, err
	}
	return EvaluateBOM(bom, opts...)
}

// EvaluateBOM assesses all cryptographic-asset components in a parsed CycloneDX BOM.
func EvaluateBOM(bom *cdx.BOM, opts ...Option) (*Report, error) {
	if bom == nil {
		return nil, fmt.Errorf("CBOM must not be nil")
	}

	var cfg assessConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	reg := cfg.registry
	if reg == nil {
		var err error
		reg, err = LoadDefaultRegistry()
		if err != nil {
			return nil, err
		}
	}

	serviceGraph := buildServiceGraph(bom)
	defaultLiveBOM := bomLooksLive(bom)

	var assessments []AssetAssessment
	if bom.Components != nil {
		for _, comp := range *bom.Components {
			if !isCryptographicAsset(comp) {
				continue
			}
			assessments = append(assessments, assessComponent(reg, comp, serviceGraph, defaultLiveBOM))
		}
	}

	slices.SortFunc(assessments, func(a, b AssetAssessment) int {
		if c := cmp.Compare(SeverityRank(a.Status), SeverityRank(b.Status)); c != 0 {
			return c
		}
		if c := cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return cmp.Compare(a.BOMRef, b.BOMRef)
	})

	if assessments == nil {
		assessments = []AssetAssessment{}
	}

	return &Report{
		ToolVersion:     cfg.toolVersion,
		CBOMSpecVersion: bom.SpecVersion.String(),
		InputSource:     cfg.inputSource,
		Summary:         summarize(assessments),
		Assessments:     assessments,
		Note:            FixedNote,
	}, nil
}

// ExitCode computes the CLI exit code for an assessment report under failOn and strict flags.
func ExitCode(r *Report, failOn FailThreshold, strict bool) int {
	if r == nil {
		return 3
	}
	switch failOn {
	case FailDeprecated:
		if r.Summary.DeprecatedClassical > 0 {
			return 1
		}
	case FailQuantumVulnerable:
		if r.Summary.DeprecatedClassical > 0 || r.Summary.QuantumVulnerable > 0 {
			return 1
		}
	case FailNone:
		// Do not fail on deprecated or quantum-vulnerable findings.
	}
	if strict && r.Summary.Unknown > 0 {
		return 2
	}
	return 0
}

func isCryptographicAsset(comp cdx.Component) bool {
	return comp.Type == cdx.ComponentTypeCryptographicAsset || comp.CryptoProperties != nil
}

func assessComponent(reg *Registry, comp cdx.Component, serviceGraph map[string][]string, defaultLiveBOM bool) AssetAssessment {
	cls := reg.ClassifyComponent(comp)

	assetType := "unknown"
	var primitive string
	if comp.CryptoProperties != nil {
		if strings.TrimSpace(string(comp.CryptoProperties.AssetType)) != "" {
			assetType = string(comp.CryptoProperties.AssetType)
		}
		if comp.CryptoProperties.AlgorithmProperties != nil {
			primitive = string(comp.CryptoProperties.AlgorithmProperties.Primitive)
		}
	}

	source, observedOnWire := resolveSource(comp, defaultLiveBOM)
	services := slices.Clone(serviceGraph[comp.BOMRef])
	locations := extractLocations(comp)

	name := strings.TrimSpace(comp.Name)
	if name == "" {
		name = comp.BOMRef
	}

	return AssetAssessment{
		BOMRef:          comp.BOMRef,
		Name:            name,
		AssetType:       assetType,
		Primitive:       primitive,
		Family:          cls.Family,
		Status:          cls.Status,
		Citation:        cls.Citation,
		MigrationTarget: cls.MigrationTarget,
		Rationale:       cls.Rationale,
		Source:          source,
		ObservedOnWire:  observedOnWire,
		Services:        services,
		Locations:       locations,
	}
}

func summarize(assessments []AssetAssessment) Summary {
	var s Summary
	s.Total = len(assessments)
	for _, a := range assessments {
		switch a.Status {
		case StatusDeprecatedClassical:
			s.DeprecatedClassical++
		case StatusQuantumVulnerable:
			s.QuantumVulnerable++
		case StatusUnknown:
			s.Unknown++
		case StatusClassicalAdequate:
			s.ClassicalAdequate++
		case StatusPQHybridOrStandardized:
			s.PQHybridOrStandardized++
		}
	}
	return s
}

func resolveSource(comp cdx.Component, defaultLiveBOM bool) (string, bool) {
	sources := propertyValues(comp.Properties, "cagility:source")
	hasLive := false
	hasImported := false
	for _, src := range sources {
		switch strings.ToLower(src) {
		case "live":
			hasLive = true
		case "cbomkit", "imported":
			hasImported = true
		case "merged":
			hasLive = true
			hasImported = true
		}
	}
	hasLiveRole := len(propertyValues(comp.Properties, "cagility:assetRole")) > 0 ||
		len(propertyValues(comp.Properties, "cagility:groupCodepoint")) > 0

	switch {
	case hasLive && hasImported:
		return "merged", hasLiveRole || isWireObservableType(comp)
	case hasLive:
		return "live", hasLiveRole || isWireObservableType(comp)
	case hasImported:
		return "cbomkit", false
	case defaultLiveBOM || hasLiveRole:
		return "live", hasLiveRole || isWireObservableType(comp)
	default:
		return "external", false
	}
}

func isWireObservableType(comp cdx.Component) bool {
	if comp.CryptoProperties == nil {
		return false
	}
	return comp.CryptoProperties.AssetType == cdx.CryptoAssetTypeAlgorithm ||
		comp.CryptoProperties.AssetType == cdx.CryptoAssetTypeProtocol
}

func bomLooksLive(bom *cdx.BOM) bool {
	if bom.Metadata != nil && bom.Metadata.Tools != nil && bom.Metadata.Tools.Components != nil {
		for _, tc := range *bom.Metadata.Tools.Components {
			if strings.EqualFold(strings.TrimSpace(tc.Name), "cagility") {
				return true
			}
		}
	}
	return false
}

func extractLocations(comp cdx.Component) []Location {
	if comp.Evidence == nil || comp.Evidence.Occurrences == nil {
		return nil
	}
	seen := make(map[Location]struct{})
	out := make([]Location, 0, len(*comp.Evidence.Occurrences))
	for _, occ := range *comp.Evidence.Occurrences {
		file := strings.TrimSpace(occ.Location)
		symbol := strings.TrimSpace(occ.Symbol)
		line := 0
		if occ.Line != nil {
			line = *occ.Line
		}
		if file == "" && symbol == "" && line == 0 {
			continue
		}
		loc := Location{File: file, Line: line, Symbol: symbol}
		if _, exists := seen[loc]; exists {
			continue
		}
		seen[loc] = struct{}{}
		out = append(out, loc)
	}
	slices.SortFunc(out, func(a, b Location) int {
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		return cmp.Compare(a.Symbol, b.Symbol)
	})
	if len(out) == 0 {
		return nil
	}
	return out
}

// buildServiceGraph maps each component BOMRef to the sorted service names that transitively depend on it.
func buildServiceGraph(bom *cdx.BOM) map[string][]string {
	serviceNames := make(map[string]string)
	if bom.Services != nil {
		for _, svc := range *bom.Services {
			if svc.BOMRef == "" {
				continue
			}
			name := strings.TrimSpace(svc.Name)
			if name == "" {
				name = svc.BOMRef
			}
			serviceNames[svc.BOMRef] = name
		}
	}
	if len(serviceNames) == 0 || bom.Dependencies == nil {
		return map[string][]string{}
	}

	adj := make(map[string][]string, len(*bom.Dependencies))
	for _, dep := range *bom.Dependencies {
		if dep.Ref == "" || dep.Dependencies == nil {
			continue
		}
		adj[dep.Ref] = append(adj[dep.Ref], *dep.Dependencies...)
	}

	refServices := make(map[string]map[string]struct{})
	for svcRef, svcName := range serviceNames {
		visited := map[string]struct{}{svcRef: {}}
		queue := []string{svcRef}
		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]
			for _, next := range adj[curr] {
				if next == "" {
					continue
				}
				if refServices[next] == nil {
					refServices[next] = make(map[string]struct{})
				}
				refServices[next][svcName] = struct{}{}
				if _, seen := visited[next]; !seen {
					visited[next] = struct{}{}
					queue = append(queue, next)
				}
			}
		}
	}

	out := make(map[string][]string, len(refServices))
	for ref, set := range refServices {
		names := make([]string, 0, len(set))
		for name := range set {
			names = append(names, name)
		}
		slices.Sort(names)
		out[ref] = names
	}
	return out
}
